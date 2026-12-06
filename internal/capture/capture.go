// Package capture finds the first UniFi inform request a device sends, either live from a network
// interface (AF_PACKET + kernel BPF filter, Linux only) or from a tcpdump capture file.
//
// It is single shot: it returns as soon as one complete POST /inform request from the device has
// been reassembled. Nothing it starts outlives the call: no goroutines are used, and the live socket
// is closed on every return path.
package capture

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/gopacket/tcpassembly"
)

// ErrNoInform is returned when the capture ended (end of file) without a complete inform request.
var ErrNoInform = errors.New("no inform request found")

// errTimeout is returned by a live source when no packet arrived within its poll interval.
var errTimeout = errors.New("capture: read timeout")

const (
	// Streams idle for streamIdleTimeout are dropped, checked every flushInterval.
	flushInterval     = 5 * time.Second
	streamIdleTimeout = 10 * time.Second

	// While waiting, a debug heartbeat is logged this often, to show the read loop is alive.
	heartbeatInterval = 10 * time.Second

	// Out-of-order reassembly buffers are bounded (a page holds ~1900 bytes).
	maxPagesPerConnection = 64
	maxPagesTotal         = 256
)

// source is satisfied by the live socket and by the pcap/pcapng readers.
type source interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// Pcap returns the first inform request sent by mac to TCP port in a pcap or pcapng stream, as written
// by `tcpdump -i eth8 -w file.pcap`. Ethernet and Linux cooked (SLL, `-i any` on older tcpdump)
// captures are supported.
func Pcap(ctx context.Context, r io.Reader, mac net.HardwareAddr, port uint16) (*Inform, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("capture: need a 6-byte MAC, got %q", mac)
	}
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("capture: reading pcap header: %w", err)
	}
	var src source
	var lt layers.LinkType
	format := "pcap"
	if bytes.Equal(magic, []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		format = "pcapng"
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("capture: opening pcapng: %w", err)
		}
		src, lt = ng, ng.LinkType()
	} else {
		pr, err := pcapgo.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("capture: opening pcap: %w", err)
		}
		src, lt = pr, pr.LinkType()
	}
	slog.Debug("capture: capture file header read", "format", format, "link", lt.String())
	switch lt {
	case layers.LinkTypeEthernet, layers.LinkTypeLinuxSLL:
	default:
		return nil, fmt.Errorf("capture: unsupported link type %s (capture on the WAN interface, e.g. tcpdump -i eth8)", lt)
	}
	return first(ctx, src, lt, mac, port)
}

// first reads packets from src until one complete inform request is reassembled, ctx is done or src ends.
func first(ctx context.Context, src source, lt layers.LinkType, mac net.HardwareAddr, port uint16) (inf *Inform, err error) {
	f := &requests{mac: mac}
	asm := tcpassembly.NewAssembler(tcpassembly.NewStreamPool(f))
	asm.MaxBufferedPagesPerConnection = maxPagesPerConnection
	asm.MaxBufferedPagesTotal = maxPagesTotal

	// clock follows packet timestamps (files) or wall time (live, while idle), so a replay closes
	// idle streams according to capture time, not to how fast the file is read.
	var clock, lastFlush time.Time
	var read, matched int
	start := time.Now()
	lastBeat := start
	slog.Debug("capture: reading packets", "mac", mac.String(), "port", port, "link", lt.String())
	defer func() {
		slog.Debug("capture: stopped reading packets", "found", inf != nil, "err", err,
			"packets", read, "matched", matched, "streams", f.streams, "elapsed", time.Since(start).Round(time.Millisecond))
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, ci, err := src.ReadPacketData()
		switch {
		case err == nil:
			read++
			clock = ci.Timestamp
			if tcp, flow, ok := match(data, lt, mac, port); ok {
				matched++
				slog.Debug("capture: packet", "src", flow.Src().String(), "sport", uint16(tcp.SrcPort), "dst", flow.Dst().String(), "dport", uint16(tcp.DstPort),
					"seq", tcp.Seq, "syn", tcp.SYN, "fin", tcp.FIN, "rst", tcp.RST, "payload", len(tcp.Payload), "len", ci.Length)
				asm.AssembleWithTimestamp(flow, tcp, ci.Timestamp)
			}
		case errors.Is(err, errTimeout):
			clock = time.Now()
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			// ErrUnexpectedEOF: the file ends mid-packet (tcpdump was killed while writing).
			return nil, ErrNoInform
		default:
			return nil, err
		}
		if f.result != nil {
			return f.result, nil
		}

		if lastFlush.IsZero() {
			lastFlush = clock
		}
		if clock.Sub(lastFlush) >= flushInterval {
			if flushed, closed := asm.FlushOlderThan(clock.Add(-streamIdleTimeout)); flushed+closed > 0 {
				slog.Debug("capture: flushed idle streams", "flushed", flushed, "closed", closed)
			}
			lastFlush = clock
		}
		if now := time.Now(); now.Sub(lastBeat) >= heartbeatInterval {
			slog.Debug("capture: still waiting for an inform", "packets", read, "matched", matched, "streams", f.streams, "elapsed", now.Sub(start).Round(time.Second))
			lastBeat = now
		}
	}
}

// match decodes a frame and reports whether it is TCP from mac to port. On live captures the kernel
// filter already guarantees this; it is repeated here for capture files and as a backstop.
func match(data []byte, lt layers.LinkType, mac net.HardwareAddr, port uint16) (*layers.TCP, gopacket.Flow, bool) {
	pkt := gopacket.NewPacket(data, lt, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	var src net.HardwareAddr
	switch l := pkt.LinkLayer().(type) {
	case *layers.Ethernet:
		src = l.SrcMAC
	case *layers.LinuxSLL:
		src = l.Addr
	}
	if !bytes.Equal(src, mac) {
		return nil, gopacket.Flow{}, false
	}
	nl := pkt.NetworkLayer()
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if nl == nil || !ok || tcp.DstPort != layers.TCPPort(port) {
		return nil, gopacket.Flow{}, false
	}
	return tcp, nl.NetworkFlow(), true
}
