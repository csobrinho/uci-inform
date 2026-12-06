//go:build linux

package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/csobrinho/uci-inform/internal/inform/informtest"
)

func fdCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc/self/fd: %v", err)
	}
	return len(ents)
}

// ownPacketSockets counts this process's open fds that are AF_PACKET sockets.
func ownPacketSockets(t *testing.T) int {
	t.Helper()
	out, err := os.ReadFile("/proc/net/packet")
	if err != nil {
		t.Skipf("no /proc/net/packet: %v", err)
	}
	inodes := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n")[1:] {
		if f := strings.Fields(line); len(f) > 0 {
			inodes[f[len(f)-1]] = true // Last column is the socket inode.
		}
	}
	ents, _ := os.ReadDir("/proc/self/fd")
	n := 0
	for _, e := range ents {
		link, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err == nil && strings.HasPrefix(link, "socket:[") && inodes[strings.Trim(link[len("socket:"):], "[]")] {
			n++
		}
	}
	return n
}

func waitGoroutines(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutine leak: %d > %d\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestLiveErrorPathsNoLeak: every failure releases what was opened. Without root, socket() itself
// fails with EPERM, which is also an error path.
func TestLiveErrorPathsNoLeak(t *testing.T) {
	fds := fdCount(t)
	for range 50 {
		if _, err := Live(context.Background(), "nonexistent0", testDev, 8080); err == nil {
			t.Fatal("unknown interface: want error")
		}
		if _, err := Live(context.Background(), "lo", net.HardwareAddr{1, 2}, 8080); err == nil {
			t.Fatal("bad MAC: want error")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Live(ctx, "lo", testDev, 8080); err == nil {
			t.Fatal("cancelled: want error")
		}
	}
	if got := fdCount(t); got != fds {
		t.Errorf("fd leak: %d open, want %d", got, fds)
	}
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (CAP_NET_RAW) for AF_PACKET")
	}
}

// TestLiveBadFilterNoLeak: a failure after socket() succeeded (the kernel rejects the filter) closes it.
func TestLiveBadFilterNoLeak(t *testing.T) {
	requireRoot(t)
	bad := []bpf.RawInstruction{{Op: 0x05, K: 100}} // Jump past the end of the program.
	fds := fdCount(t)
	for range 50 {
		if s, err := openPacketSocket("lo", bad, snapLen, pollTimeout); err == nil {
			s.Close()
			t.Fatal("kernel accepted an invalid filter")
		}
	}
	if got := fdCount(t); got != fds {
		t.Errorf("fd leak: %d open, want %d", got, fds)
	}
}

// TestLiveTimeout: with no matching traffic Live returns at the deadline, promptly.
func TestLiveTimeout(t *testing.T) {
	requireRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	_, err := Live(ctx, "lo", net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}, 1)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want DeadlineExceeded", err)
	}
	if d := time.Since(start); d > time.Second+2*pollTimeout {
		t.Errorf("returned after %v", d)
	}
	if n := ownPacketSockets(t); n != 0 {
		t.Errorf("%d AF_PACKET sockets left open", n)
	}
}

// TestLiveLoopback captures real HTTP POSTs over loopback. Each loopback packet is seen twice
// (outgoing and incoming), which also exercises duplicate-segment handling.
func TestLiveLoopback(t *testing.T) {
	requireRoot(t)
	// Loopback frames carry lo's own MAC as source: all zeros on most systems, a real address on the UDM.
	loMAC := net.HardwareAddr{0, 0, 0, 0, 0, 0}
	if ifi, err := net.InterfaceByName("lo"); err == nil && len(ifi.HardwareAddr) == 6 {
		loMAC = ifi.HardwareAddr
	}
	body := informtest.Encode(informtest.Key, loMAC, testPayload, informtest.Options{})

	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })}
	go func() { _ = srv.Serve(ln) }() // Returns http.ErrServerClosed on Close.
	defer srv.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	url := fmt.Sprintf("http://%s/inform", ln.Addr())
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	base, fds := runtime.NumGoroutine(), fdCount(t)
	for i := range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		type result struct {
			inf *Inform
			err error
		}
		res := make(chan result, 1)
		go func() {
			inf, err := Live(ctx, "lo", loMAC, port)
			res <- result{inf, err}
		}()
		time.Sleep(50 * time.Millisecond) // Socket open.
		resp, err := client.Post(url, "application/x-binary", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		r := <-res
		cancel()
		if r.err != nil {
			t.Fatalf("run %d: %v", i, r.err)
		}
		if !bytes.Equal(r.inf.Body, body) {
			t.Fatalf("run %d: body mismatch", i)
		}
	}
	client.CloseIdleConnections()
	srv.Close()
	waitGoroutines(t, base)
	if got := fdCount(t); got > fds {
		t.Errorf("fd leak: %d open, want <= %d", got, fds)
	}
	if n := ownPacketSockets(t); n != 0 {
		t.Errorf("%d AF_PACKET sockets left open", n)
	}
}
