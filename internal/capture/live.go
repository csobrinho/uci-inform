//go:build linux

package capture

import (
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/google/gopacket/layers"
)

// pollTimeout bounds how long a live read blocks, i.e. how quickly cancellation is noticed.
const pollTimeout = 500 * time.Millisecond

// Live captures on iface until it has the first inform request sent by mac to TCP port, or ctx is done
// (use a deadline: the UCI informs every ~45-60 s). Only matching packets reach userspace: the BPF filter
// runs in the kernel. Needs CAP_NET_RAW. The socket is closed before Live returns.
func Live(ctx context.Context, iface string, mac net.HardwareAddr, port uint16) (*Inform, error) {
	filter, err := Filter(mac, port)
	if err != nil {
		return nil, err
	}
	slog.Debug("capture: opening packet socket", "iface", iface, "filter_instructions", len(filter))
	sock, err := openPacketSocket(iface, filter, snapLen, pollTimeout)
	if err != nil {
		return nil, err
	}
	defer func() {
		err := sock.Close()
		slog.Debug("capture: packet socket closed", "err", err)
	}()

	slog.Debug("capture: listening", "iface", iface, "mac", mac.String(), "port", port)
	inf, err := first(ctx, sock, layers.LinkTypeEthernet, mac, port)
	if st, serr := sock.Stats(); serr == nil {
		slog.Debug("capture: socket stats", "packets", st.Packets, "drops", st.Drops)
	}
	return inf, err
}
