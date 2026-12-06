package capture

import (
	"encoding/binary"
	"fmt"
	"net"

	"golang.org/x/net/bpf"
)

// snapLen is the number of bytes kept for each accepted packet. It is large enough for
// GRO/GSO-coalesced frames, which can exceed the interface MTU.
const snapLen = 262144

// Filter returns a classic BPF program that accepts only the packets a device sends to
// its inform endpoint: Ethernet source == mac, IPv4 or IPv6, TCP, destination port == port.
// Everything else (other hosts, other ports, server replies, UDP, ...) is dropped in the kernel
// before it is copied to userspace.
//
// Equivalent tcpdump expression:
//
//	ether src <mac> and (ip or ip6) and tcp dst port <port>
//
// Limitations: IPv4 fragments other than the first are dropped and IPv6 extension headers are
// not walked (the TCP header must directly follow the fixed IPv6 header). UniFi devices send
// neither for inform traffic.
func Filter(mac net.HardwareAddr, port uint16) ([]bpf.RawInstruction, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("bpf: need a 6-byte Ethernet MAC, got %d bytes", len(mac))
	}
	macHi := uint32(binary.BigEndian.Uint16(mac[0:2])) // Ethernet bytes 6-7.
	macLo := binary.BigEndian.Uint32(mac[2:6])         // Ethernet bytes 8-11.
	p := uint32(port)

	// Jump offsets are relative to the next instruction. The numbers in the comments are the
	// instruction indexes; accept = 18, reject = 19.
	prog := []bpf.Instruction{
		// Ethernet source MAC.
		/* 0 */ bpf.LoadAbsolute{Off: 8, Size: 4},
		/* 1 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: macLo, SkipFalse: 17},
		/* 2 */ bpf.LoadAbsolute{Off: 6, Size: 2},
		/* 3 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: macHi, SkipFalse: 15},
		// EtherType.
		/* 4 */ bpf.LoadAbsolute{Off: 12, Size: 2},
		/* 5 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86dd, SkipTrue: 8}, // IPv6 -> 14.
		/* 6 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipFalse: 12},

		// IPv4: protocol TCP, not a non-first fragment, TCP dst port at 14 + IHL*4 + 2.
		/* 7 */ bpf.LoadAbsolute{Off: 23, Size: 1},
		/* 8 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipFalse: 10},
		/* 9 */ bpf.LoadAbsolute{Off: 20, Size: 2},
		/* 10 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 8},
		/* 11 */ bpf.LoadMemShift{Off: 14},
		/* 12 */ bpf.LoadIndirect{Off: 16, Size: 2},
		/* 13 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipTrue: 4, SkipFalse: 5},

		// IPv6: next header TCP, TCP dst port at 14 + 40 + 2.
		/* 14 */ bpf.LoadAbsolute{Off: 20, Size: 1},
		/* 15 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipFalse: 3},
		/* 16 */ bpf.LoadAbsolute{Off: 56, Size: 2},
		/* 17 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: p, SkipFalse: 1},

		/* 18 */ bpf.RetConstant{Val: snapLen},
		/* 19 */ bpf.RetConstant{Val: 0},
	}
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return nil, fmt.Errorf("bpf: assemble: %w", err)
	}
	return raw, nil
}
