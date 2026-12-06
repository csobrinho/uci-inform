//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/csobrinho/uci-inform/internal/problem"
)

// Source says where to get the inform from.
type Source struct {
	MAC     net.HardwareAddr // Modem MAC address, as seen on the wire.
	Port    uint16           // Inform TCP port.
	Pcap    string           // Capture file to read ("-" for stdin); empty: capture live.
	Iface   string           // Live: interface to capture on.
	Timeout time.Duration    // Live: give up after this long.
}

// One returns the first inform from src. Errors carry a problem code.
func One(ctx context.Context, src Source) (*Inform, error) {
	start := time.Now()
	var inf *Inform
	var err error
	if src.Pcap != "" {
		slog.Debug("capture: start", "mode", "file", "file", src.Pcap, "mac", src.MAC.String(), "port", src.Port)
		inf, err = fromFile(ctx, src)
	} else {
		slog.Debug("capture: start", "mode", "live", "iface", src.Iface, "mac", src.MAC.String(), "port", src.Port, "timeout", src.Timeout)
		inf, err = live(ctx, src)
	}
	if err != nil {
		slog.Debug("capture: failed", "err", err, "elapsed", time.Since(start).Round(time.Millisecond))
		return nil, err
	}
	slog.Info("inform captured", "src", inf.Src, "bytes", len(inf.Body), "waited", time.Since(start).Round(time.Millisecond))
	return inf, nil
}

func fromFile(ctx context.Context, src Source) (*Inform, error) {
	r := io.Reader(os.Stdin)
	if src.Pcap != "-" {
		f, err := os.Open(src.Pcap)
		if err != nil {
			return nil, problem.Wrap(problem.Config, err)
		}
		defer f.Close()
		slog.Debug("capture: file opened", "file", src.Pcap)
		r = f
	}
	inf, err := Pcap(ctx, r, src.MAC, src.Port)
	switch {
	case errors.Is(err, ErrNoInform):
		return nil, problem.Wrap(problem.NoInform, err)
	case errors.Is(err, context.Canceled):
		return nil, problem.Wrap(problem.Interrupted, err)
	case err != nil:
		return nil, problem.Wrap(problem.Config, err) // Unreadable or unsupported capture file.
	}
	return inf, nil
}

func live(ctx context.Context, src Source) (*Inform, error) {
	ctx, cancel := context.WithTimeout(ctx, src.Timeout)
	defer cancel()
	inf, err := Live(ctx, src.Iface, src.MAC, src.Port)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return nil, problem.Wrap(problem.NoInform, fmt.Errorf("no inform from %s within %v", src.MAC, src.Timeout))
	case errors.Is(err, context.Canceled):
		return nil, problem.Wrap(problem.Interrupted, err)
	case err != nil:
		return nil, problem.Wrap(problem.CaptureFailed, err)
	}
	return inf, nil
}
