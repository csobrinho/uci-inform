//go:build linux

package capture

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/google/gopacket"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// packetSocket is a minimal AF_PACKET reader. Unlike pcapgo.EthernetHandle it:
//   - attaches the BPF filter before binding, so no unfiltered packet is ever queued;
//   - never blocks indefinitely: reads time out after pollTimeout so callers can observe cancellation;
//   - is owned by a single goroutine, so Close cannot race with a blocked read;
//   - closes the socket on every error path.
//
// All kernel state (the socket and its filter) is released when the socket is closed or the process
// exits, even on SIGKILL. The interface's promiscuous mode is never touched.
type packetSocket struct {
	fd          int
	buf         []byte
	pollTimeout time.Duration
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openPacketSocket opens an AF_PACKET socket on iface with filter attached.
func openPacketSocket(iface string, filter []bpf.RawInstruction, snaplen int, pollTimeout time.Duration) (_ *packetSocket, err error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("afpacket: interface %q: %w", iface, err)
	}
	if len(filter) == 0 {
		return nil, errors.New("afpacket: empty filter")
	}

	// Protocol 0: the socket receives nothing until it is bound with a protocol below.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("afpacket: socket: %w", err)
	}
	defer func() {
		if err != nil {
			unix.Close(fd)
		}
	}()

	sf := make([]unix.SockFilter, len(filter))
	for i, ins := range filter {
		sf[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(sf)), Filter: &sf[0]}); err != nil {
		return nil, fmt.Errorf("afpacket: attach filter: %w", err)
	}
	slog.Debug("afpacket: socket created, filter attached", "fd", fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifi.Index}); err != nil {
		return nil, fmt.Errorf("afpacket: bind %q: %w", iface, err)
	}
	slog.Debug("afpacket: bound", "iface", iface, "ifindex", ifi.Index)
	return &packetSocket{fd: fd, buf: make([]byte, snaplen), pollTimeout: pollTimeout}, nil
}

// ReadPacketData returns the next packet, or errTimeout if none arrived within the poll interval.
// The returned slice is a copy and stays valid after the next call.
func (s *packetSocket) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(s.pollTimeout/time.Millisecond))
	if err == unix.EINTR || (err == nil && n == 0) {
		return nil, gopacket.CaptureInfo{}, errTimeout
	}
	if err != nil {
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("afpacket: poll: %w", err)
	}
	if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
		// POLLERR is also raised when the interface goes down (ENETDOWN).
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("afpacket: socket error (revents %#x), interface down?", fds[0].Revents)
	}
	// MSG_TRUNC: the return value is the real length even when larger than buf.
	length, _, err := unix.Recvfrom(s.fd, s.buf, unix.MSG_TRUNC|unix.MSG_DONTWAIT)
	if err == unix.EAGAIN || err == unix.EINTR {
		return nil, gopacket.CaptureInfo{}, errTimeout
	}
	if err != nil {
		return nil, gopacket.CaptureInfo{}, fmt.Errorf("afpacket: recv: %w", err)
	}
	capLen := min(length, len(s.buf))
	data := make([]byte, capLen)
	copy(data, s.buf[:capLen])
	return data, gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: capLen, Length: length}, nil
}

// Stats returns packets accepted by the filter and dropped by the socket since the previous call.
func (s *packetSocket) Stats() (*unix.TpacketStats, error) {
	return unix.GetsockoptTpacketStats(s.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
}

// Close releases the socket. It is safe to call more than once.
func (s *packetSocket) Close() error {
	if s.fd < 0 {
		return nil
	}
	err := unix.Close(s.fd)
	s.fd = -1
	return err
}
