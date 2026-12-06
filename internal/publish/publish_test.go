package publish

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/csobrinho/uci-inform/internal/capture"
	"github.com/csobrinho/uci-inform/internal/hass"
	"github.com/csobrinho/uci-inform/internal/mqttpub"
	"github.com/csobrinho/uci-inform/internal/problem"
	"github.com/csobrinho/uci-inform/internal/uci"
)

var mac = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}

func outcome(t *testing.T) Outcome {
	t.Helper()
	payload, err := os.ReadFile("../uci/testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	st, err := uci.Parse(payload)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 4, 21, 0, 0, 0, time.UTC)
	return Outcome{Inform: &capture.Inform{Body: []byte("TNBU raw"), Time: at}, Payload: payload, Status: st}
}

func ha() hass.Config {
	return hass.Config{DiscoveryPrefix: "homeassistant", BaseTopic: "uip", MAC: mac, ExpireAfter: time.Minute, Problems: problem.All}
}

func TestStdout(t *testing.T) {
	o := outcome(t)
	for _, tc := range []struct {
		f    Format
		o    Outcome
		want func(string) bool
	}{
		{Raw, o, func(s string) bool { return s == "TNBU raw" }},
		{Status, o, func(s string) bool { return s == string(o.Payload)+"\n" }},
		{Summary, o, func(s string) bool { return strings.Contains(s, `"operational": true`) }},
		{None, o, func(s string) bool { return s == "" }},
		// Nothing to print when the run failed before producing it.
		{Summary, Outcome{Inform: o.Inform, Payload: o.Payload, Err: errors.New("x")}, func(s string) bool { return s == "" }},
		{Status, Outcome{Inform: o.Inform}, func(s string) bool { return s == "" }},
		{Raw, Outcome{}, func(s string) bool { return s == "" }},
	} {
		var b strings.Builder
		if err := Publish(context.Background(), Config{Format: tc.f}, &b, tc.o); err != nil {
			t.Fatal(err)
		}
		if !tc.want(b.String()) {
			t.Errorf("%s: wrote %.80q", tc.f, b.String())
		}
	}
}

func TestMessages(t *testing.T) {
	o := outcome(t)
	cfg := ha()

	msgs := messages(cfg, o)
	last := msgs[len(msgs)-1]
	if last.Topic != cfg.StatusTopic() {
		t.Fatalf("status must be last, got %s", last.Topic)
	}
	var st struct {
		Problem     string `json:"problem"`
		LastAttempt string `json:"time"`
	}
	if err := json.Unmarshal(last.Payload, &st); err != nil {
		t.Fatal(err)
	}
	if st.Problem != problem.None || !strings.HasPrefix(st.LastAttempt, "2026-12-04T21:00:00") {
		t.Errorf("status = %s", last.Payload)
	}
	if msgs[len(msgs)-2].Topic != cfg.StateTopic() || len(msgs) < 27 {
		t.Errorf("want full discovery then state, got %d messages", len(msgs))
	}

	// Failed decode: problem entities and status only, no state.
	failed := messages(cfg, Outcome{Inform: o.Inform, Err: problem.Wrap(problem.DecryptFailed, errors.New("bad key"))})
	for _, m := range failed {
		if m.Topic == cfg.StateTopic() {
			t.Error("failed run published state")
		}
	}
	if err := json.Unmarshal(failed[len(failed)-1].Payload, &st); err != nil {
		t.Fatal(err)
	}
	if st.Problem != problem.DecryptFailed || len(failed) != 3 {
		t.Errorf("failed: %d messages, status %s", len(failed), failed[len(failed)-1].Payload)
	}
}

func TestMQTTError(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	var b strings.Builder
	cfg := Config{Format: Summary, HA: ha(), MQTT: mqttpub.Options{URL: "tcp://" + addr, ClientID: "t", Timeout: time.Second}}
	err := Publish(context.Background(), cfg, &b, outcome(t))
	if err == nil || !strings.HasPrefix(err.Error(), "mqtt: ") {
		t.Errorf("err = %v", err)
	}
	if b.Len() == 0 {
		t.Error("stdout must be written even when MQTT fails")
	}
}
