// Package uci parses the status a UniFi Cable Internet (UCI) modem reports in its inform payload:
// DOCSIS state, downstream/upstream channel tables and the DOCSIS event log.
package uci

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

// Status is the subset of the UCI inform payload this tool uses.
type Status struct {
	Model        string `json:"model"`
	ModelDisplay string `json:"model_display"`
	Version      string `json:"version"`
	Serial       string `json:"serial"`
	MAC          string `json:"mac"`
	Hostname     string `json:"hostname"`

	Uptime    int64  `json:"uptime"`    // Seconds since the modem booted.
	Time      int64  `json:"time"`      // Modem clock, Unix seconds.
	Timestamp string `json:"timestamp"` // Modem clock, local time without zone ("2006-01-02T15:04:05").

	CI         CIState        `json:"ci_state_table"`
	Downstream []DSChannel    `json:"ds_table"`    // DOCSIS 3.0 SC-QAM downstream.
	OFDM       []OFDMChannel  `json:"ofdm_table"`  // DOCSIS 3.1 OFDM downstream.
	Upstream   []USChannel    `json:"us_table"`    // DOCSIS 3.0 SC-QAM upstream.
	OFDMA      []OFDMAChannel `json:"ofdma_table"` // DOCSIS 3.1 OFDMA upstream.

	EventLog string `json:"ev_log_docsis"` // Newline separated DOCSIS events, see Events.
}

// CIState is the cable interface state.
type CIState struct {
	State        string `json:"ci_state"`         // "Operational" when online.
	Mode         string `json:"ci_mode"`          // "D3.1", "D3.0".
	ReinitReason string `json:"ci_reinit_reason"` // Why the cable interface last (re)initialised, e.g. "POWER_ON".
	Version      string `json:"ci_version"`
	LLDStatus    int    `json:"ci_lld_status"`
	SWDLStatus   string `json:"ci_sw_dl_status"`
	CMMAC        string `json:"ci_mac"`
	CMTSMAC      string `json:"ci_cmts_mac"`
}

// Operational reports whether the modem is online.
func (c CIState) Operational() bool { return strings.EqualFold(c.State, "Operational") }

// DSChannel is an SC-QAM downstream channel.
type DSChannel struct {
	ID            int    `json:"ch_id"`
	Freq          Number `json:"freq"` // MHz.
	Modulation    string `json:"modulation"`
	Power         Number `json:"pwr"` // dBmV.
	RawSNR        Number `json:"snr"` // Reported negative, e.g. -40.9; see SNR.
	Speed         Number `json:"speed"`
	State         string `json:"state"`
	Correctable   int64  `json:"correctable"`    // Corrected codewords since the modem booted.
	Uncorrectable int64  `json:"uncorrectable"`  // Uncorrectable codewords since the modem booted.
	TotalReceived int64  `json:"total_received"` // Codewords received since the modem booted.
}

// SNR returns the downstream SNR/MER in dB (the UCI reports it negated).
func (c DSChannel) SNR() float64 { return math.Abs(c.RawSNR.Float()) }

// InUse reports whether the slot carries a channel: unused slots report frequency 0, sometimes as "Locked".
func (c DSChannel) InUse() bool { return c.Freq.Valid() && c.Freq > 0 }

// Locked reports whether the channel is in use and locked.
func (c DSChannel) Locked() bool { return c.InUse() && locked(c.State) }

// OFDMChannel is a DOCSIS 3.1 downstream OFDM channel. The UCI reports SNR as 0 here (not measured).
type OFDMChannel struct {
	ID          int    `json:"ch_id"`
	Freq        Number `json:"freq"`
	Power       Number `json:"pwr"`
	RawSNR      Number `json:"snr"`
	Speed       Number `json:"speed"`
	State       string `json:"state"`
	PrimaryPort int    `json:"primary_port"`
}

func (c OFDMChannel) InUse() bool  { return c.Freq.Valid() && c.Freq > 0 }
func (c OFDMChannel) Locked() bool { return c.InUse() && locked(c.State) }

// USChannel is an SC-QAM upstream channel.
type USChannel struct {
	ID         int    `json:"ch_id"`
	Freq       Number `json:"freq"`
	Modulation string `json:"modulation"`
	Power      Number `json:"pwr"` // Transmit power, dBmV.
	Power16    Number `json:"pwr_1_6"`
	Speed      Number `json:"speed"`
	State      string `json:"state"`
	Type       string `json:"type"`
}

// InUse: unused upstream slots report a placeholder frequency (10.0) with type "unknown".
func (c USChannel) InUse() bool {
	return c.Freq.Valid() && c.Freq > 0 && !strings.EqualFold(strings.TrimSpace(c.Type), "unknown")
}
func (c USChannel) Locked() bool { return c.InUse() && locked(c.State) }

// OFDMAChannel is a DOCSIS 3.1 upstream OFDMA channel. Unused slots are reported as "Not Locked"
// with all values 0.
type OFDMAChannel struct {
	ID         int    `json:"ch_id"`
	Freq       Number `json:"freq"`
	Power      Number `json:"pwr"`
	Power16    Number `json:"pwr_1_6"`
	Speed      Number `json:"speed"`
	State      string `json:"state"`
	FirstActSC int    `json:"first_act_sc"`
	LastActSC  int    `json:"last_act_sc"`
	Symbols    int    `json:"symbols"`
}

func (c OFDMAChannel) InUse() bool  { return c.Freq.Valid() && c.Freq > 0 }
func (c OFDMAChannel) Locked() bool { return c.InUse() && locked(c.State) }

func locked(state string) bool { return strings.EqualFold(strings.TrimSpace(state), "Locked") }

// Parse decodes an inform JSON payload. It fails if the payload is not from a UCI (no ci_state_table)
// or lacks any field the summaries rely on (see validate).
func Parse(payload []byte) (*Status, error) {
	var s struct {
		Status
		CIRaw json.RawMessage `json:"ci_state_table"`
	}
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, fmt.Errorf("uci: %w", err)
	}
	if len(s.CIRaw) == 0 || string(s.CIRaw) == "null" {
		return nil, fmt.Errorf("uci: payload has no ci_state_table (model %q): not a UCI?", s.Model)
	}
	if err := json.Unmarshal(s.CIRaw, &s.CI); err != nil {
		return nil, fmt.Errorf("uci: ci_state_table: %w", err)
	}
	if err := validate(payload, &s.Status); err != nil {
		return nil, err
	}
	return &s.Status, nil
}

// Location returns the modem's time zone, derived from its Unix time and local timestamp.
// Falls back to UTC when either is missing.
func (s *Status) Location() *time.Location {
	local, err := time.Parse("2006-01-02T15:04:05", s.Timestamp)
	if err != nil || s.Time == 0 {
		return time.UTC
	}
	off := local.Sub(time.Unix(s.Time, 0).UTC()).Round(15 * time.Minute)
	if off == 0 {
		return time.UTC
	}
	return time.FixedZone("", int(off.Seconds()))
}

// Now returns the modem's clock in its time zone (zero if unknown).
func (s *Status) Now() time.Time {
	if s.Time == 0 {
		return time.Time{}
	}
	return time.Unix(s.Time, 0).In(s.Location())
}

// Events parses the DOCSIS event log.
func (s *Status) Events() []Event { return ParseEvents(s.EventLog, s.Now()) }
