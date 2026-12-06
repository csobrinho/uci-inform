//go:build linux

package capture

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"github.com/csobrinho/uci-inform/internal/capture/capturetest"
	"github.com/csobrinho/uci-inform/internal/inform/informtest"
)

// syncBuffer is a bytes.Buffer safe for the logger.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// debugLog routes slog to a buffer at debug level for the rest of the test.
func debugLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// wantInOrder checks that each message appears in log, in this order.
func wantInOrder(t *testing.T, log string, msgs ...string) {
	t.Helper()
	rest := log
	for _, m := range msgs {
		i := strings.Index(rest, `msg="`+m)
		if i < 0 {
			t.Fatalf("missing (or out of order) %q in log:\n%s", m, log)
		}
		rest = rest[i+len(m):]
	}
}

func writeCapture(t *testing.T, mac []byte, withInform bool) string {
	t.Helper()
	p := capturetest.New(t, layers.LinkTypeEthernet)
	p.Conn(mac, 40000, []byte("GET / HTTP/1.1\r\n\r\n"), true, true, 1428, nil)
	if withInform {
		p.Conn(mac, 40001, informtest.Request(informtest.Encode(informtest.Key, mac, testPayload, informtest.Options{})), true, true, 100, nil)
	}
	path := filepath.Join(t.TempDir(), "c.pcap")
	if err := os.WriteFile(path, p.Pcap(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDebugTrail checks that a debug log shows every stage a capture reached.
func TestDebugTrail(t *testing.T) {
	log := debugLog(t)
	src := Source{MAC: testDev, Port: 8080, Pcap: writeCapture(t, testDev, true)}
	if _, err := One(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	wantInOrder(t, log.String(),
		"capture: start",
		"capture: file opened",
		"capture: capture file header read",
		"capture: reading packets",
		"capture: packet",
		"capture: new TCP stream",
		"capture: not a POST request",
		"capture: new TCP stream",
		"capture: inform request headers read, waiting for body",
		"capture: inform request complete",
		"capture: stopped reading packets",
		"inform captured",
	)
	if !strings.Contains(log.String(), "found=true") || !strings.Contains(log.String(), "streams=2") {
		t.Errorf("stop summary missing counts:\n%s", log)
	}
}

func TestDebugTrailNotFound(t *testing.T) {
	log := debugLog(t)
	src := Source{MAC: testDev, Port: 8080, Pcap: writeCapture(t, testDev, false)}
	if _, err := One(context.Background(), src); err == nil {
		t.Fatal("want error")
	}
	wantInOrder(t, log.String(), "capture: start", "capture: reading packets", "capture: stopped reading packets", "capture: failed")
	if !strings.Contains(log.String(), "found=false") {
		t.Errorf("stop summary should say found=false:\n%s", log)
	}
}

// TestDebugTrailLive covers the socket breadcrumbs and the close on timeout (needs CAP_NET_RAW).
func TestDebugTrailLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	log := debugLog(t)
	src := Source{MAC: testDev, Port: 8080, Iface: "lo", Timeout: 300 * time.Millisecond}
	if _, err := One(context.Background(), src); err == nil {
		t.Fatal("want timeout")
	}
	wantInOrder(t, log.String(),
		"capture: start",
		"capture: opening packet socket",
		"afpacket: socket created, filter attached",
		"afpacket: bound",
		"capture: listening",
		"capture: reading packets",
		"capture: stopped reading packets",
		"capture: socket stats",
		"capture: packet socket closed",
		"capture: failed",
	)
}
