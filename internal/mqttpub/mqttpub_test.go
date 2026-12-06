package mqttpub

import (
	"context"
	"io"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	mqttserver "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/csobrinho/uci-inform/internal/hass"
)

type received struct {
	mu   sync.Mutex
	msgs map[string]packets.Packet
}

func (r *received) get(topic string) (packets.Packet, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.msgs[topic]
	return p, ok
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// broker starts an embedded MQTT broker accepting user/pass and records every publication.
func broker(t *testing.T) (string, *received) {
	t.Helper()
	srv := mqttserver.New(&mqttserver.Options{InlineClient: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := srv.AddHook(new(auth.Hook), &auth.Options{Ledger: &auth.Ledger{
		Auth: auth.AuthRules{{Username: "user", Password: "pass", Allow: true}},
		ACL:  auth.ACLRules{{Filters: auth.Filters{"#": auth.ReadWrite}}},
	}}); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	if err := srv.AddListener(listeners.NewTCP(listeners.Config{ID: "tcp", Address: addr})); err != nil {
		t.Fatal(err)
	}
	rec := &received{msgs: map[string]packets.Packet{}}
	if err := srv.Subscribe("#", 1, func(_ *mqttserver.Client, _ packets.Subscription, pk packets.Packet) {
		rec.mu.Lock()
		rec.msgs[pk.TopicName] = pk
		rec.mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(); err != nil { // Returns once the listeners run.
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return "tcp://" + addr, rec
}

var msgs = []hass.Message{
	{Topic: "homeassistant/sensor/x/a/config", Payload: []byte(`{"a":1}`), Retain: true},
	{Topic: "uci-inform/x/state", Payload: []byte(`{"b":2}`), Retain: true},
	{Topic: "uci-inform/x/event", Payload: []byte(`c`), Retain: false},
}

func TestPublish(t *testing.T) {
	url, rec := broker(t)
	err := Publish(context.Background(), Options{URL: url, Username: "user", Password: "pass", ClientID: "test", Timeout: 5 * time.Second}, msgs)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		var pk packets.Packet
		var ok bool
		for range 100 { // Delivery to the inline subscriber is asynchronous.
			if pk, ok = rec.get(m.Topic); ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !ok {
			t.Fatalf("%s not received", m.Topic)
		}
		if string(pk.Payload) != string(m.Payload) || pk.FixedHeader.Retain != m.Retain || pk.FixedHeader.Qos != 1 {
			t.Errorf("%s: payload %q retain %v qos %d", m.Topic, pk.Payload, pk.FixedHeader.Retain, pk.FixedHeader.Qos)
		}
	}
	// The client must not leave goroutines behind (the broker's own goroutines are expected).
	deadline := time.Now().Add(2 * time.Second)
	for pahoGoroutines() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := pahoGoroutines(); n > 0 {
		buf := make([]byte, 1<<16)
		t.Errorf("%d paho goroutines left\n%s", n, buf[:runtime.Stack(buf, true)])
	}
}

func pahoGoroutines() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "eclipse/paho.mqtt.golang.")
}

func TestPublishErrors(t *testing.T) {
	url, _ := broker(t)

	t.Run("bad password", func(t *testing.T) {
		err := Publish(context.Background(), Options{URL: url, Username: "user", Password: "wrong", ClientID: "t2", Timeout: 3 * time.Second}, msgs)
		if err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		err := Publish(context.Background(), Options{URL: "tcp://" + freeAddr(t), ClientID: "t3", Timeout: 3 * time.Second}, msgs)
		if err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("silent server times out", func(t *testing.T) {
		// Accepts TCP but never speaks MQTT.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
			}
		}()
		start := time.Now()
		err = Publish(context.Background(), Options{URL: "tcp://" + ln.Addr().String(), ClientID: "t4", Timeout: 500 * time.Millisecond}, msgs)
		if err == nil {
			t.Fatal("want error")
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("took %v", d)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := Publish(ctx, Options{URL: url, Username: "user", Password: "pass", ClientID: "t5"}, msgs); err == nil {
			t.Fatal("want error")
		}
	})
}
