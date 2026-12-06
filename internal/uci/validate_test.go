package uci

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// mutate decodes the fixture, applies f and re-encodes it.
func mutate(t *testing.T, f func(m map[string]any)) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func row(m map[string]any, table string, i int) map[string]any {
	return m[table].([]any)[i].(map[string]any)
}

// firstUnused returns the index of the first placeholder slot in table.
func firstUnused(t *testing.T, m map[string]any, table string) int {
	for i, r := range m[table].([]any) {
		if f, _ := r.(map[string]any)["freq"].(string); strings.TrimSpace(f) == "0.0" || strings.TrimSpace(f) == "0" {
			return i
		}
		if f, ok := r.(map[string]any)["freq"].(float64); ok && f == 0 {
			return i
		}
	}
	t.Fatalf("%s has no placeholder slot", table)
	return -1
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		f    func(m map[string]any)
		want string // Substring of the error; empty: must parse.
	}{
		{"fixture", func(m map[string]any) {}, ""},
		{"no ds_table", func(m map[string]any) { delete(m, "ds_table") }, `missing "ds_table"`},
		{"null us_table", func(m map[string]any) { m["us_table"] = nil }, `missing "us_table"`},
		{"empty ds_table", func(m map[string]any) { m["ds_table"] = []any{} }, "ds_table: empty"},
		{"empty ofdma_table is fine", func(m map[string]any) { m["ofdma_table"] = []any{} }, ""},
		{"renamed table", func(m map[string]any) { m["downstream"] = m["ds_table"]; delete(m, "ds_table") }, `missing "ds_table"`},
		{"table not a list", func(m map[string]any) { m["ofdm_table"] = map[string]any{"a": 1} }, "ofdm_table"},
		{"no event log", func(m map[string]any) { delete(m, "ev_log_docsis") }, `missing "ev_log_docsis"`},
		{"empty event log is fine", func(m map[string]any) { m["ev_log_docsis"] = "" }, ""},
		{"no time", func(m map[string]any) { delete(m, "time") }, `missing "time"`},
		{"no uptime", func(m map[string]any) { delete(m, "uptime") }, `missing "uptime"`},
		{"no ci_mode", func(m map[string]any) { delete(m["ci_state_table"].(map[string]any), "ci_mode") }, `ci_state_table: missing "ci_mode"`},
		{"empty ci_state", func(m map[string]any) { m["ci_state_table"].(map[string]any)["ci_state"] = "" }, "empty ci_state"},
		{"in-use row without pwr", func(m map[string]any) { delete(row(m, "ds_table", 0), "pwr") }, `ds_table[0]: missing "pwr"`},
		{"in-use row with bad pwr", func(m map[string]any) { row(m, "us_table", 0)["pwr"] = "N/A" }, `us_table[0]: pwr "N/A" is not a number`},
		{"in-use row with bad snr", func(m map[string]any) { row(m, "ds_table", 0)["snr"] = "" }, `ds_table[0]: snr "" is not a number`},
		{"in-use row without codewords", func(m map[string]any) { delete(row(m, "ds_table", 2), "uncorrectable") }, `ds_table[2]: missing "uncorrectable"`},
		{"row without freq", func(m map[string]any) { delete(row(m, "ofdma_table", 0), "freq") }, `ofdma_table[0]: missing "freq"`},
		{"row with bad freq", func(m map[string]any) { row(m, "ds_table", 1)["freq"] = "abc" }, `ds_table[1]: freq "abc" is not a number`},
		{"wrong type", func(m map[string]any) { row(m, "ds_table", 0)["correctable"] = "x" }, "uci:"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(mutate(t, tc.f))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("want success, got %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestValidatePlaceholderSlots(t *testing.T) {
	// A placeholder slot only needs its shape: no power or SNR.
	in := mutate(t, func(m map[string]any) {
		r := row(m, "ds_table", firstUnused(t, m, "ds_table"))
		delete(r, "pwr")
		delete(r, "snr")
	})
	if _, err := Parse(in); err != nil {
		t.Errorf("placeholder without pwr/snr: %v", err)
	}
}

func TestValidateNotOperational(t *testing.T) {
	// While the modem is offline only ci_state is required; Status.Check reports not_operational.
	in := mutate(t, func(m map[string]any) {
		m["ci_state_table"].(map[string]any)["ci_state"] = "Ranging"
		delete(m, "ds_table")
		delete(m, "ev_log_docsis")
	})
	s, err := Parse(in)
	if err != nil {
		t.Fatalf("not operational: %v", err)
	}
	if s.Check() == nil {
		t.Error("Check must report not operational")
	}
}

func TestValidateCapsIssues(t *testing.T) {
	in := mutate(t, func(m map[string]any) {
		for _, k := range requiredTop[1:] {
			delete(m, k)
		}
	})
	_, err := Parse(in)
	if err == nil || !strings.Contains(err.Error(), "(and 2 more)") || strings.Count(err.Error(), `missing "`) != maxIssues {
		t.Errorf("err = %v", err)
	}
}
