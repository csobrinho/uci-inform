package hass

import (
	"encoding/json"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/csobrinho/uci-inform/internal/problem"
	"github.com/csobrinho/uci-inform/internal/uci"
)

var cfg = Config{
	DiscoveryPrefix: "homeassistant",
	BaseTopic:       "uci-inform",
	MAC:             net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01},
	ExpireAfter:     25 * time.Minute,
	Problems:        problem.All,
}

func fixtureState(t *testing.T) *State {
	t.Helper()
	b, err := os.ReadFile("../uci/testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	st, err := uci.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return NewState(st, time.Unix(1775540158, 0))
}

func decode(t *testing.T, m Message) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(m.Payload, &v); err != nil {
		t.Fatalf("%s: %v", m.Topic, err)
	}
	return v
}

// lookup resolves a dotted path in decoded JSON, reporting whether every key exists.
func lookup(v any, path string) bool {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		if v, ok = m[k]; !ok {
			return false
		}
	}
	return true
}

var pathRE = regexp.MustCompile(`value_json((?:\.[a-z0-9_]+)+)`)

func TestDiscovery(t *testing.T) {
	msgs := cfg.Discovery(Device{Model: "UCI", ModelDisplay: "UniFi Cable Internet", Firmware: "1.5.3"}, false)
	state := decode(t, cfg.StateMessage(fixtureState(t)))
	status := decode(t, cfg.StatusMessage(problem.None, "", time.Now()))

	seen := map[string]bool{}
	for _, m := range msgs {
		if !m.Retain || !strings.HasPrefix(m.Topic, "homeassistant/") || !strings.HasSuffix(m.Topic, "/config") {
			t.Errorf("bad discovery message %s retain=%v", m.Topic, m.Retain)
		}
		c := decode(t, m)
		id := c["unique_id"].(string)
		key := m.Topic[len("homeassistant/"):strings.Index(m.Topic[len("homeassistant/"):], "/")+len("homeassistant/")] + "/" + id // HA unique_ids are per domain.
		if seen[m.Topic] || seen[key] {
			t.Errorf("duplicate %s / %s", m.Topic, id)
		}
		seen[m.Topic], seen[key] = true, true
		if !strings.HasPrefix(id, "uci_00005e005301_") {
			t.Errorf("unique_id %q", id)
		}
		dev := c["device"].(map[string]any)
		if dev["sw_version"] != "1.5.3" || dev["name"] != "UniFi UCI" {
			t.Errorf("%s: device = %v", id, dev)
		}

		// Every value_json path used by a template must exist in the payload of its topic.
		payload := state
		if c["state_topic"] == cfg.StatusTopic() {
			payload = status
		} else if c["state_topic"] != cfg.StateTopic() {
			t.Errorf("%s: state_topic %v", id, c["state_topic"])
		}
		for _, key := range []string{"value_template", "json_attributes_template"} {
			tmpl, _ := c[key].(string)
			for _, m := range pathRE.FindAllStringSubmatch(tmpl, -1) {
				if !lookup(payload, strings.TrimPrefix(m[1], ".")) {
					t.Errorf("%s: %s references value_json%s, missing from payload", id, key, m[1])
				}
			}
		}

		_, expires := c["expire_after"]
		if wantExpire := id != "uci_00005e005301_last_update"; expires != wantExpire {
			t.Errorf("%s: expire_after present = %v, want %v", id, expires, wantExpire)
		}
	}
	if len(msgs) < 25 {
		t.Errorf("only %d entities", len(msgs))
	}
	for _, want := range []string{
		"homeassistant/sensor/uci_00005e005301/problem/config",
		"homeassistant/binary_sensor/uci_00005e005301/problem/config",
		"homeassistant/binary_sensor/uci_00005e005301/online/config",
		"homeassistant/sensor/uci_00005e005301/ds_uncorrectable/config",
		"homeassistant/sensor/uci_00005e005301/t3_timeout_1h/config",
	} {
		if !seen[want] {
			t.Errorf("missing %s", want)
		}
	}
}

func TestDiscoveryStatusOnly(t *testing.T) {
	msgs := cfg.Discovery(Device{}, true)
	if len(msgs) != 2 {
		t.Fatalf("%d messages, want the 2 problem entities", len(msgs))
	}
	for _, m := range msgs {
		c := decode(t, m)
		if c["state_topic"] != cfg.StatusTopic() {
			t.Errorf("%s: %v", m.Topic, c["state_topic"])
		}
		if _, ok := c["device"].(map[string]any)["sw_version"]; ok {
			t.Errorf("%s: sw_version must be omitted when unknown", m.Topic)
		}
	}
	enum := decode(t, msgs[0])
	if opts, _ := enum["options"].([]any); len(opts) != len(problem.All) {
		t.Errorf("enum options = %v", enum["options"])
	}
}

func TestState(t *testing.T) {
	s := fixtureState(t)
	if !s.Online || s.CableState != "Operational" || s.LastBoot == nil {
		t.Errorf("state = %+v", s)
	}
	if want := time.Unix(1775540158-33424, 0).UTC().Round(time.Minute); !s.LastBoot.Equal(want) {
		t.Errorf("last boot %v, want %v", s.LastBoot, want)
	}
	if s.DS.Locked != 29 || s.DS.Attributes.Channels != 29 || s.DS.Attributes.Slots != 32 || len(s.DS.Attributes.List) != 32 {
		t.Errorf("ds = %d locked, attrs %+v", s.DS.Locked, s.DS.Attributes.Channels)
	}
	if s.US.Locked != 4 || len(s.US.Attributes.List) != s.US.Attributes.Slots || s.OFDMA.Locked != 1 || s.OFDM.Locked != 2 {
		t.Errorf("us/ofdma/ofdm = %d/%d/%d", s.US.Locked, s.OFDMA.Locked, s.OFDM.Locked)
	}
	// Every slot is listed; unused ones carry only id and status.
	statuses := map[string]int{}
	for _, c := range s.DS.Attributes.List {
		statuses[c.Status]++
		if c.Status == statusUnused && (c.Locked || c.FreqMHz != nil || c.PowerDBmV != nil || c.SNRdB != nil || c.Uncorrectable != nil) {
			t.Errorf("unused slot has values: %+v", c)
		}
	}
	if statuses[statusLocked] != 29 || statuses[statusUnused] != 3 || statuses[statusNotLocked] != 0 {
		t.Errorf("ds statuses = %v", statuses)
	}
	if s.DS.SNRMin == nil || *s.DS.SNRMin < 30 || s.US.SNRMin != nil || s.DS.Uncorrectable == nil || s.US.Uncorrectable != nil {
		t.Errorf("snr/codewords: %+v", s.DS)
	}
	if s.LastCritical == nil || s.LastCritical.Text == "" {
		t.Errorf("last critical = %+v", s.LastCritical)
	}
	for _, k := range []string{"t3_timeout", "t4_timeout", "sync_loss", "profile_change"} {
		if _, ok := s.Events[k]; !ok {
			t.Errorf("events missing %s", k)
		}
	}
	// Attributes stay well below HA's 16 KiB recorder limit.
	b, _ := json.Marshal(s.DS.Attributes)
	if len(b) > 8<<10 {
		t.Errorf("ds attributes are %d bytes", len(b))
	}
}

func TestStateEmpty(t *testing.T) {
	// A modem that is not synced: no channels. Must still produce every key, as nulls.
	s := NewState(&uci.Status{CI: uci.CIState{State: "Ranging"}}, time.Now())
	m := decode(t, cfg.StateMessage(s))
	for _, p := range []string{"ds.power_min", "ds.snr_min", "ds.correctable", "last_boot", "last_critical", "us.attributes.channel_list"} {
		if !lookup(m, p) {
			t.Errorf("missing %s", p)
		}
	}
	if m["online"] != false {
		t.Errorf("online = %v", m["online"])
	}
}

func TestStatusMessage(t *testing.T) {
	long := strings.Repeat("x", 400)
	m := decode(t, cfg.StatusMessage(problem.DecryptFailed, long, time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)))
	if m["problem"] != "decrypt_failed" || len(m["detail"].(string)) > 255 || m["time"] != "2026-01-02T03:04:05Z" {
		t.Errorf("status = %v", m)
	}
}

func TestEntityCategories(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range entities() {
		key := e.component + "/" + e.id
		seen[key] = true
		if want := map[bool]string{true: "", false: "diagnostic"}[primary[key]]; e.category != want {
			t.Errorf("%s: category %q, want %q", key, e.category, want)
		}
	}
	for key := range primary {
		if !seen[key] {
			t.Errorf("primary entity %s does not exist", key)
		}
	}
	if n := len(seen) - len(primary); n < 15 {
		t.Errorf("only %d diagnostic entities", n)
	}
}

func TestSlotStatus(t *testing.T) {
	for _, tc := range []struct {
		inUse, locked bool
		want          string
	}{{false, false, statusUnused}, {true, false, statusNotLocked}, {true, true, statusLocked}} {
		if got := slot(7, tc.inUse, tc.locked); got.Status != tc.want || got.ID != 7 || got.Locked != tc.locked {
			t.Errorf("slot(inUse=%v, locked=%v) = %+v, want status %s", tc.inUse, tc.locked, got, tc.want)
		}
	}
}

// Jinja's tojson sorts keys, so HA would show channel_list rows as correctable, freq_mhz, id, ...;
// HA's to_json keeps the order the state is published in (id, status, locked, ...).
func TestAttributesKeepOrder(t *testing.T) {
	for _, e := range entities() {
		if e.attrs != "" && (strings.Contains(e.attrs, "tojson") || !strings.Contains(e.attrs, "| to_json")) {
			t.Errorf("%s/%s attrs = %q, want | to_json", e.component, e.id, e.attrs)
		}
	}
	b, err := json.Marshal(slot(1, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), `{"id":1,"status":"locked","locked":true,`) {
		t.Errorf("channel row starts %s", b)
	}
}
