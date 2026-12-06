package uci

import (
	"encoding/json"
	"testing"
)

func TestSummarize(t *testing.T) {
	s := loadFixture(t)
	sum := Summarize(s)
	if !sum.Operational || sum.Mode != "D3.1" || sum.Uptime == 0 {
		t.Errorf("summary = %+v", sum)
	}
	if g := sum.Downstream; g.Slots != 32 || g.Channels != 29 || g.Locked != 29 || g.SNR == nil || g.Power == nil || g.Uncorrectable == nil {
		t.Fatalf("downstream = %+v", g)
	}
	if r := sum.Downstream.SNR; r.Min > r.Avg || r.Avg > r.Max || r.Min < 30 {
		t.Errorf("downstream SNR = %+v", r)
	}
	if g := sum.OFDMA; g.Slots != 2 || g.Channels != 1 || g.Locked != 1 || g.Power.Min != 53.64 || g.Power.Max != 53.64 {
		t.Errorf("ofdma = %+v %+v (the unused slot must not count)", g, g.Power)
	}
	if g := sum.Upstream; g.Slots != 8 || g.Channels != 4 || g.Locked != 4 || g.SNR != nil || g.Uncorrectable != nil {
		t.Errorf("upstream = %+v", g)
	}
	if ec := sum.Events[KindT3Timeout]; ec.Total == 0 || ec.Last == nil {
		t.Errorf("t3 = %+v", ec)
	}
	if _, err := json.Marshal(sum); err != nil {
		t.Errorf("marshal: %v", err)
	}
}

func TestSummarizeEmpty(t *testing.T) {
	sum := Summarize(&Status{CI: CIState{State: "Ranging"}})
	if sum.Operational || sum.Downstream.Power != nil || sum.Downstream.Uncorrectable != nil {
		t.Errorf("summary = %+v", sum)
	}
	if _, err := json.Marshal(sum); err != nil { // No NaN may leak into JSON.
		t.Errorf("marshal: %v", err)
	}
}

func TestSummarizeUnlockedAndInvalid(t *testing.T) {
	s := &Status{
		CI: CIState{State: "Operational"},
		Downstream: []DSChannel{
			{ID: 1, Freq: 495, State: "Locked", Power: 1, RawSNR: -40, Uncorrectable: 5},
			{ID: 2, Freq: 501, State: "Not Locked", Power: -20, RawSNR: 0, Uncorrectable: 7},
			{ID: 4, Freq: 0, State: "Locked", Modulation: "QAM16"}, // Placeholder slot reported as Locked.
			{ID: 3, Freq: 507, State: "Locked", Power: Number(nanF()), RawSNR: -38},
		},
	}
	g := Summarize(s).Downstream
	if g.Slots != 4 || g.Channels != 3 || g.Locked != 2 || *g.Uncorrectable != 12 {
		t.Errorf("group = %+v", g)
	}
	if g.Power.Min != 1 || g.Power.Max != 1 { // Unlocked and invalid values excluded.
		t.Errorf("power = %+v", g.Power)
	}
	if g.SNR.Min != 38 || g.SNR.Max != 40 {
		t.Errorf("snr = %+v", g.SNR)
	}
}

func nanF() float64 {
	var n Number
	_ = n.UnmarshalJSON([]byte(`""`)) // Never fails: non-numbers decode to NaN.
	return n.Float()
}
