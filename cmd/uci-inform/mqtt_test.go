package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mqttserver "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/csobrinho/uci-inform/internal/inform/informtest"
)

type store struct {
	mu   sync.Mutex
	msgs map[string]packets.Packet
}

func (s *store) snapshot() map[string]packets.Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]packets.Packet, len(s.msgs))
	for k, v := range s.msgs {
		out[k] = v
	}
	return out
}

func (s *store) reset() {
	s.mu.Lock()
	s.msgs = map[string]packets.Packet{}
	s.mu.Unlock()
}

func startBroker(t *testing.T) (string, *store) {
	t.Helper()
	srv := mqttserver.New(&mqttserver.Options{InlineClient: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err := srv.AddHook(new(auth.Hook), &auth.Options{Ledger: &auth.Ledger{
		Auth: auth.AuthRules{{Username: "ha", Password: "secret", Allow: true}},
		ACL:  auth.ACLRules{{Filters: auth.Filters{"#": auth.ReadWrite}}},
	}}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if err := srv.AddListener(listeners.NewTCP(listeners.Config{ID: "tcp", Address: addr})); err != nil {
		t.Fatal(err)
	}
	st := &store{msgs: map[string]packets.Packet{}}
	if err := srv.Subscribe("#", 1, func(_ *mqttserver.Client, _ packets.Subscription, pk packets.Packet) {
		st.mu.Lock()
		st.msgs[pk.TopicName] = pk
		st.mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	if err := srv.Serve(); err != nil { // Returns once the listeners run.
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return "tcp://" + addr, st
}

// waitFor polls until topic arrived (inline delivery is asynchronous).
func waitFor(t *testing.T, st *store, topic string) packets.Packet {
	t.Helper()
	for range 200 {
		if pk, ok := st.snapshot()[topic]; ok {
			return pk
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s not published; got %d topics", topic, len(st.snapshot()))
	return packets.Packet{}
}

func TestRunMQTT(t *testing.T) {
	url, st := startBroker(t)
	path, _ := writePcap(t, devMAC, fixture(t))

	envFile := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(envFile, []byte(strings.Join([]string{
		"# settings",
		"UCI_MAC=" + devMAC.String(),
		"UCI_AUTHKEY=" + informtest.Key,
		"MQTT_URL=" + url,
		"export MQTT_USER=ha",
		`MQTT_PASSWORD="secret"`,
	}, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"UCI_MAC", "UCI_AUTHKEY", "MQTT_URL", "MQTT_USER", "MQTT_PASSWORD"} {
		t.Setenv(k, "") // Only the env file may provide them.
	}

	code, _, errs := runCLI(t, "-env-file", envFile, "-pcap", path, "-output", "none")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	const node = "uci_00005e005301"
	status := waitFor(t, st, "uci-inform/"+node+"/status")
	state := waitFor(t, st, "uci-inform/"+node+"/state")
	waitFor(t, st, "homeassistant/sensor/"+node+"/ds_locked/config")
	if !status.FixedHeader.Retain || !state.FixedHeader.Retain {
		t.Error("status/state must be retained")
	}
	var s struct{ Problem string }
	if err := json.Unmarshal(status.Payload, &s); err != nil {
		t.Fatal(err)
	}
	if s.Problem != "none" {
		t.Errorf("status = %s", status.Payload)
	}
	var stateJSON struct {
		Online bool
		DS     struct{ Locked int }
	}
	if err := json.Unmarshal(state.Payload, &stateJSON); err != nil {
		t.Fatal(err)
	}
	if !stateJSON.Online || stateJSON.DS.Locked != 29 {
		t.Errorf("state = %s", state.Payload)
	}
	configs := 0
	for topic := range st.snapshot() {
		if strings.HasPrefix(topic, "homeassistant/") {
			configs++
		}
	}
	if configs < 25 {
		t.Errorf("%d discovery configs", configs)
	}

	// A failing run publishes its problem and only the problem entities; the state is untouched.
	st.reset()
	t.Setenv("UCI_AUTHKEY", "ffffffffffffffffffffffffffffffff") // Process env wins over the file.
	code, _, _ = runCLI(t, "-env-file", envFile, "-pcap", path, "-output", "none")
	if code != exitFailure {
		t.Fatalf("wrong key: exit %d", code)
	}
	status = waitFor(t, st, "uci-inform/"+node+"/status")
	if err := json.Unmarshal(status.Payload, &s); err != nil {
		t.Fatal(err)
	}
	if s.Problem != "decrypt_failed" {
		t.Errorf("status = %s", status.Payload)
	}
	time.Sleep(100 * time.Millisecond)
	got := st.snapshot()
	if _, ok := got["uci-inform/"+node+"/state"]; ok {
		t.Error("failed run must not publish state")
	}
	if _, ok := got["homeassistant/sensor/"+node+"/ds_locked/config"]; ok {
		t.Error("failed run must only announce the problem entities")
	}
	if _, ok := got["homeassistant/binary_sensor/"+node+"/problem/config"]; !ok {
		t.Error("failed run must announce the problem entities")
	}
}

func TestRunMQTTBrokerDown(t *testing.T) {
	path, _ := writePcap(t, devMAC, fixture(t))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	t.Setenv("UCI_AUTHKEY", informtest.Key)
	t.Setenv("MQTT_URL", "tcp://"+addr)
	code, out, errs := runCLI(t, "-mac", devMAC.String(), "-pcap", path)
	if code != exitFailure || !strings.Contains(errs, "publish failed") {
		t.Errorf("exit %d, stderr:\n%s", code, errs)
	}
	if !strings.Contains(out, `"operational": true`) {
		t.Errorf("summary still printed to stdout, got %q", out)
	}
}
