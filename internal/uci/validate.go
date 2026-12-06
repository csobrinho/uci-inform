package uci

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// maxIssues caps how many problems one error lists.
const maxIssues = 5

// requiredTop are the payload keys every UCI inform carries. The channel tables list every hardware
// slot, in use or not, so they are never empty on a working modem.
var requiredTop = []string{"ci_state_table", "ds_table", "ofdm_table", "us_table", "ofdma_table", "uptime", "time", "ev_log_docsis"}

// requiredCI are the cable interface fields the entities use.
var requiredCI = []string{"ci_state", "ci_mode", "ci_reinit_reason"}

// table describes one channel table: keys every row has (placeholders included) and keys an in-use
// row must have.
type table struct {
	name     string
	nonEmpty bool
	allRows  []string
	inUse    []string
}

var tables = []table{
	{"ds_table", true, []string{"ch_id", "freq", "state"}, []string{"pwr", "snr", "modulation", "correctable", "uncorrectable"}},
	{"ofdm_table", false, []string{"ch_id", "freq", "state"}, []string{"pwr"}},
	{"us_table", true, []string{"ch_id", "freq", "state", "type"}, []string{"pwr", "modulation"}},
	{"ofdma_table", false, []string{"ch_id", "freq", "state"}, []string{"pwr"}},
}

// validate checks that payload carries everything the summaries and entities rely on, so a firmware
// change that renames or drops a field fails loudly instead of reporting zeros. s is payload decoded.
// Only ci_state is required while the modem is not operational.
func validate(payload []byte, s *Status) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(payload, &top); err != nil {
		return fmt.Errorf("uci: %w", err)
	}
	if strings.TrimSpace(s.CI.State) == "" {
		return errors.New("uci: payload is missing expected data: ci_state_table: empty ci_state")
	}
	if !s.CI.Operational() {
		// While the modem is not online the tables may be absent or partial; that is reported as
		// not_operational (Status.Check), which is the real problem, rather than as a parse failure.
		return nil
	}

	var issues []string
	add := func(format string, args ...any) { issues = append(issues, fmt.Sprintf(format, args...)) }

	for _, k := range requiredTop {
		if v, ok := top[k]; !ok || string(v) == "null" {
			add("missing %q", k)
		}
	}
	var ci map[string]json.RawMessage
	if json.Unmarshal(top["ci_state_table"], &ci) == nil {
		for _, k := range requiredCI {
			if _, ok := ci[k]; !ok {
				add("ci_state_table: missing %q", k)
			}
		}
	}
	if _, ok := top["time"]; ok && s.Time <= 0 {
		add("time: not a Unix time (%d)", s.Time)
	}

	inUse := map[string]func(i int) bool{
		"ds_table":    func(i int) bool { return s.Downstream[i].InUse() },
		"ofdm_table":  func(i int) bool { return s.OFDM[i].InUse() },
		"us_table":    func(i int) bool { return s.Upstream[i].InUse() },
		"ofdma_table": func(i int) bool { return s.OFDMA[i].InUse() },
	}
	numbers := map[string]func(i int) map[string]Number{
		"ds_table": func(i int) map[string]Number {
			c := s.Downstream[i]
			return map[string]Number{"freq": c.Freq, "pwr": c.Power, "snr": c.RawSNR}
		},
		"ofdm_table": func(i int) map[string]Number {
			c := s.OFDM[i]
			return map[string]Number{"freq": c.Freq, "pwr": c.Power}
		},
		"us_table": func(i int) map[string]Number {
			c := s.Upstream[i]
			return map[string]Number{"freq": c.Freq, "pwr": c.Power}
		},
		"ofdma_table": func(i int) map[string]Number {
			c := s.OFDMA[i]
			return map[string]Number{"freq": c.Freq, "pwr": c.Power}
		},
	}
	for _, t := range tables {
		raw, ok := top[t.name]
		if !ok || string(raw) == "null" {
			continue // Already reported.
		}
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			add("%s: not a list of channels", t.name)
			continue
		}
		if t.nonEmpty && len(rows) == 0 {
			add("%s: empty", t.name)
		}
		for i, row := range rows {
			for _, k := range t.allRows {
				if _, ok := row[k]; !ok {
					add("%s[%d]: missing %q", t.name, i, k)
				}
			}
			nums := numbers[t.name](i)
			if !nums["freq"].Valid() {
				add("%s[%d]: freq %s is not a number", t.name, i, row["freq"])
			}
			if !inUse[t.name](i) {
				continue // Placeholder slot: only its shape matters.
			}
			for _, k := range t.inUse {
				if _, ok := row[k]; !ok {
					add("%s[%d]: missing %q", t.name, i, k)
				} else if n, isNum := nums[k]; isNum && !n.Valid() {
					add("%s[%d]: %s %s is not a number", t.name, i, k, row[k])
				}
			}
		}
	}

	if len(issues) == 0 {
		return nil
	}
	more := ""
	if len(issues) > maxIssues {
		more = fmt.Sprintf(" (and %d more)", len(issues)-maxIssues)
		issues = issues[:maxIssues]
	}
	return errors.New("uci: payload is missing expected data: " + strings.Join(issues, "; ") + more)
}
