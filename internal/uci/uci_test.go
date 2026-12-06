package uci

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestNumber(t *testing.T) {
	tests := []struct {
		in    string
		want  float64
		valid bool
	}{
		{`" 495.0"`, 495, true},
		{`"-40.9"`, -40.9, true},
		{`"  16.4"`, 16.4, true},
		{`"0.00"`, 0, true},
		{`1240`, 1240, true},
		{`-1.5`, -1.5, true},
		{`""`, 0, false},
		{`"N/A"`, 0, false},
		{`null`, 0, false},
	}
	for _, tc := range tests {
		var n Number
		if err := json.Unmarshal([]byte(tc.in), &n); err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if n.Valid() != tc.valid || (tc.valid && n.Float() != tc.want) {
			t.Errorf("%s = %v (valid %v), want %v (valid %v)", tc.in, n.Float(), n.Valid(), tc.want, tc.valid)
		}
	}
	var n Number
	if err := json.Unmarshal([]byte(`{}`), &n); err == nil && n.Valid() {
		t.Errorf("object decoded as %v", n)
	}
}

func loadFixture(t *testing.T) *Status {
	t.Helper()
	b, err := os.ReadFile("testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParse(t *testing.T) {
	s := loadFixture(t)
	if s.Model != "UCI" || s.Version == "" {
		t.Errorf("model/version = %q/%q", s.Model, s.Version)
	}
	if !s.CI.Operational() || s.CI.Mode != "D3.1" || s.CI.ReinitReason != "POWER_ON" {
		t.Errorf("CI = %+v", s.CI)
	}
	if len(s.Downstream) != 32 || len(s.OFDM) != 2 || len(s.Upstream) != 8 || len(s.OFDMA) != 2 {
		t.Fatalf("tables = %d/%d/%d/%d, want 32/2/8/2", len(s.Downstream), len(s.OFDM), len(s.Upstream), len(s.OFDMA))
	}

	ds := s.Downstream[0]
	if ds.ID != 1 || ds.Freq != 495 || ds.Power != 0.8 || ds.SNR() != 40.9 || !ds.Locked() || ds.Modulation != "QAM256" {
		t.Errorf("ds[0] = %+v, SNR %v", ds, ds.SNR())
	}
	if ds.TotalReceived == 0 {
		t.Error("ds[0] total_received not parsed")
	}
	if o := s.OFDM[0]; o.Freq != 623.6 || o.Power != 1.3 || o.Speed != 1240 || !o.Locked() {
		t.Errorf("ofdm[0] = %+v", o)
	}
	if u := s.Upstream[0]; u.Freq != 16.4 || u.Power != 42.27 || u.Power16 != 36.25 || u.Type != "STDMA" || !u.Locked() {
		t.Errorf("us[0] = %+v", u)
	}
	if a := s.OFDMA[0]; a.Power != 53.64 || !a.Locked() || a.LastActSC != 1923 {
		t.Errorf("ofdma[0] = %+v", a)
	}
	if a := s.OFDMA[1]; a.Locked() || a.Freq != 0 {
		t.Errorf("ofdma[1] (unused slot) = %+v", a)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{``, `[]`, `{"model":"U6-Pro"}`, `{"ci_state_table":null}`, `{"ci_state_table":"x"}`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%q) succeeded", in)
		}
	}
	// Tables are only required while operational: a modem that is not synced yet may report none.
	s, err := Parse([]byte(`{"model":"UCI","ci_state_table":{"ci_state":"Ranging"}}`))
	if err != nil || s.CI.Operational() || len(s.Downstream) != 0 {
		t.Errorf("minimal: %+v, %v", s, err)
	}
}

func TestLocation(t *testing.T) {
	s := loadFixture(t)
	// The fixture's modem clock is UTC-8 (2026-04-06T21:35:58 local at 2026-04-07T05:35:58Z).
	if _, off := s.Now().Zone(); off != -8*3600 {
		t.Errorf("offset = %d, want -28800", off)
	}
	if got := s.Now().Format("2006-01-02T15:04:05"); got != s.Timestamp {
		t.Errorf("Now = %s, want %s", got, s.Timestamp)
	}
	if loc := (&Status{}).Location(); loc != time.UTC {
		t.Errorf("no clock: %v", loc)
	}
}

func TestEvents(t *testing.T) {
	s := loadFixture(t)
	evs := s.Events()
	if len(evs) < 10 {
		t.Fatalf("%d events", len(evs))
	}
	e := evs[0]
	if e.Kind != KindT3Timeout || e.Level != "Critical" || e.Text != "No Ranging Response received - T3 time-out" {
		t.Errorf("event[0] = %+v", e)
	}
	if got := e.Time.Format("2006-01-02 15:04:05 -0700"); got != "2026-04-06 10:37:01 -0800" {
		t.Errorf("event[0] time = %s", got)
	}
	counts := map[Kind]int{}
	for _, e := range evs {
		counts[e.Kind]++
		if e.Time.IsZero() || e.Time.After(s.Now()) {
			t.Errorf("event time %v outside log range (now %v): %+v", e.Time, s.Now(), e)
		}
	}
	if counts[KindT3Timeout] == 0 || counts[KindProfileChange] == 0 || counts[KindPowerAdjustment] == 0 {
		t.Errorf("kinds = %v", counts)
	}
}

func TestParseEventsYearRollover(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 0, 0, 0, time.FixedZone("", -8*3600))
	log := "12-31 23:59:00 : [Critical] Started Unicast Maintenance Ranging - No Response received - T3 time-out;CM-MAC=02:00:00:00:00:02;\n" +
		"01-02 02:00:00 : [Critical] Received Response to Broadcast Maintenance Request, But no Unicast Maintenance opportunities received - T4 time out;CM-MAC=x;\n" +
		"01-02 02:30:00 : [Critical] SYNC Timing Synchronization failure - Loss of Sync;CM-MAC=x;\n" +
		"garbage line\n\n"
	evs := ParseEvents(log, now)
	if len(evs) != 4 {
		t.Fatalf("%d events: %+v", len(evs), evs)
	}
	if evs[0].Time.Year() != 2026 || evs[1].Time.Year() != 2027 {
		t.Errorf("years = %d, %d", evs[0].Time.Year(), evs[1].Time.Year())
	}
	want := []Kind{KindT3Timeout, KindT4Timeout, KindSyncLoss, KindOther}
	for i, k := range want {
		if evs[i].Kind != k {
			t.Errorf("event %d kind = %s, want %s", i, evs[i].Kind, k)
		}
	}
	if !evs[3].Time.IsZero() || evs[3].Text != "garbage line" {
		t.Errorf("garbage = %+v", evs[3])
	}
	if evs := ParseEvents(log, time.Time{}); !evs[0].Time.IsZero() {
		t.Error("zero now must give zero times")
	}
}
