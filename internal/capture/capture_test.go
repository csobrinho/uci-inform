package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/csobrinho/uci-inform/internal/capture/capturetest"
	"github.com/csobrinho/uci-inform/internal/inform/informtest"
)

var testPayload = []byte(`{"model":"UCI"}`)

func TestPcap(t *testing.T) {
	body := informtest.Encode(informtest.Key, testDev, testPayload, informtest.Options{})
	req := informtest.Request(body)
	otherBody := informtest.Request(informtest.Encode(informtest.Key, testOther, testPayload, informtest.Options{}))
	big := fmt.Appendf(nil, "POST /inform HTTP/1.1\r\nContent-Length: %d\r\n\r\n", MaxBody+1)
	chunked := []byte("POST /inform HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")

	tests := []struct {
		name  string
		lt    layers.LinkType
		build func(p *capturetest.File)
		found bool
	}{
		{"single segment", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req, true, true, 1428, nil)
		}, true},
		{"many segments", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req, true, true, 50, nil)
		}, true},
		{"out of order", layers.LinkTypeEthernet, func(p *capturetest.File) {
			n := (len(req) + 99) / 100
			order := []int{}
			for i := n - 1; i >= 0; i-- {
				order = append(order, i)
			}
			p.Conn(testDev, 40000, req, true, true, 100, order)
		}, true},
		{"retransmission", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req, true, true, 50, []int{0, 1, 1, 0, 2, 3})
		}, true},
		{"no FIN", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req, true, false, 1428, nil)
		}, true},
		{"linux sll", layers.LinkTypeLinuxSLL, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req, true, true, 1428, nil)
		}, true},
		{"other device", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testOther, 40000, otherBody, true, true, 1428, nil)
		}, false},
		{"header MAC mismatch", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, otherBody, true, true, 1428, nil)
		}, false},
		{"missed SYN then full", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req[20:], false, true, 1428, nil)
			p.Conn(testDev, 40001, req, true, true, 1428, nil)
		}, true},
		{"missed SYN only", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req[20:], false, true, 1428, nil)
		}, false},
		{"non-inform then inform", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), true, true, 1428, nil)
			p.Conn(testDev, 40001, req, true, true, 1428, nil)
		}, true},
		{"garbage", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, bytes.Repeat([]byte{0xff}, 5000), true, true, 1428, nil)
		}, false},
		{"truncated request", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, req[:len(req)-10], true, true, 1428, nil)
		}, false},
		{"body too large", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, big, true, true, 1428, nil)
		}, false},
		{"chunked", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, chunked, true, true, 1428, nil)
		}, false},
		{"short body", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, []byte("POST /inform HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"), true, true, 1428, nil)
		}, false},
		{"headers too large", layers.LinkTypeEthernet, func(p *capturetest.File) {
			p.Conn(testDev, 40000, append([]byte("POST /inform HTTP/1.1\r\nX: "), bytes.Repeat([]byte{'a'}, maxHeader+10)...), true, true, 1428, nil)
		}, false},
	}
	for _, tc := range tests {
		for _, ng := range []bool{false, true} {
			name := tc.name
			if ng {
				name += "/pcapng"
			}
			t.Run(name, func(t *testing.T) {
				p := capturetest.New(t, tc.lt)
				tc.build(p)
				data := p.Pcap()
				if ng {
					data = p.Pcapng()
				}
				inf, err := Pcap(context.Background(), bytes.NewReader(data), testDev, 8080)
				if !tc.found {
					if !errors.Is(err, ErrNoInform) {
						t.Fatalf("err = %v, want ErrNoInform", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Pcap: %v", err)
				}
				if !bytes.Equal(inf.Body, body) {
					t.Errorf("body mismatch: %d bytes, want %d", len(inf.Body), len(body))
				}
				if inf.Dst != "[fe80::5ad6:1fff:fe62:3db9]:8080" {
					t.Errorf("Dst = %q", inf.Dst)
				}
				if inf.Time.IsZero() {
					t.Error("zero Time")
				}
			})
		}
	}
}

func TestPcapErrors(t *testing.T) {
	req := informtest.Request(informtest.Encode(informtest.Key, testDev, testPayload, informtest.Options{}))
	p := capturetest.New(t, layers.LinkTypeEthernet)
	p.Conn(testDev, 40000, req, true, true, 1428, nil)
	good := p.Pcap()

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Pcap(ctx, bytes.NewReader(good), testDev, 8080); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("truncated file", func(t *testing.T) {
		if _, err := Pcap(context.Background(), bytes.NewReader(good[:len(good)-100]), testDev, 8080); !errors.Is(err, ErrNoInform) {
			t.Errorf("err = %v, want ErrNoInform", err)
		}
	})
	t.Run("not a pcap", func(t *testing.T) {
		if _, err := Pcap(context.Background(), bytes.NewReader([]byte("hello world, not a pcap")), testDev, 8080); err == nil || errors.Is(err, ErrNoInform) {
			t.Errorf("err = %v, want a format error", err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		if _, err := Pcap(context.Background(), bytes.NewReader(nil), testDev, 8080); err == nil {
			t.Error("want error")
		}
	})
	t.Run("raw IP link type", func(t *testing.T) {
		var out bytes.Buffer
		if err := pcapgo.NewWriter(&out).WriteFileHeader(65536, layers.LinkTypeRaw); err != nil {
			t.Fatal(err)
		}
		if _, err := Pcap(context.Background(), &out, testDev, 8080); err == nil || errors.Is(err, ErrNoInform) {
			t.Errorf("err = %v, want unsupported link type", err)
		}
	})
	t.Run("bad mac", func(t *testing.T) {
		if _, err := Pcap(context.Background(), bytes.NewReader(good), net.HardwareAddr{1}, 8080); err == nil {
			t.Error("want error")
		}
	})
}

// TestPcapNoLeak runs many captures in one process: no goroutines, bounded heap.
func TestPcapNoLeak(t *testing.T) {
	req := informtest.Request(informtest.Encode(informtest.Key, testDev, testPayload, informtest.Options{}))
	p := capturetest.New(t, layers.LinkTypeEthernet)
	for i := range 10 {
		p.Conn(testDev, uint16(40000+i), []byte("GET / HTTP/1.1\r\n\r\n"), true, i%2 == 0, 1428, nil)
	}
	p.Conn(testDev, 41000, req, true, true, 100, nil)
	data := p.Pcap()

	runtime.GC()
	base := runtime.NumGoroutine()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 500 {
		if _, err := Pcap(context.Background(), bytes.NewReader(data), testDev, 8080); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if n := runtime.NumGoroutine(); n > base {
		t.Errorf("goroutines: %d > %d", n, base)
	}
	if grow := int64(after.HeapInuse) - int64(before.HeapInuse); grow > 4<<20 {
		t.Errorf("heap grew by %d bytes over 500 runs", grow)
	}
}
