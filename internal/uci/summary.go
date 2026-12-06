package uci

import (
	"math"
	"time"
)

// Range is the min/avg/max of a value across the locked channels of a group.
type Range struct {
	Min float64 `json:"min"`
	Avg float64 `json:"avg"`
	Max float64 `json:"max"`
}

// Group aggregates one channel table.
type Group struct {
	Slots         int    `json:"slots"`                   // Rows in the table, including unused placeholder slots.
	Channels      int    `json:"channels"`                // Slots carrying a channel (see InUse).
	Locked        int    `json:"locked"`                  // Channels in use and locked.
	Power         *Range `json:"power_dbmv,omitempty"`    // Locked channels only.
	SNR           *Range `json:"snr_db,omitempty"`        // SC-QAM downstream only.
	Correctable   *int64 `json:"correctable,omitempty"`   // Since modem boot, SC-QAM downstream only.
	Uncorrectable *int64 `json:"uncorrectable,omitempty"` // Since modem boot, SC-QAM downstream only.
}

// EventCount counts the DOCSIS events of one kind in the modem's log.
type EventCount struct {
	Total    int        `json:"total"`
	LastHour int        `json:"last_hour"` // Relative to the modem's clock.
	Last     *time.Time `json:"last,omitempty"`
}

// Summary is a compact view of a Status.
type Summary struct {
	Model        string    `json:"model"`
	Firmware     string    `json:"firmware"`
	State        string    `json:"state"`
	Operational  bool      `json:"operational"`
	Mode         string    `json:"mode"`
	ReinitReason string    `json:"reinit_reason"`
	Uptime       int64     `json:"uptime_s"`
	ModemTime    time.Time `json:"modem_time"`

	Downstream Group `json:"downstream"`
	OFDM       Group `json:"ofdm"`
	Upstream   Group `json:"upstream"`
	OFDMA      Group `json:"ofdma"`

	Events map[Kind]EventCount `json:"events"`
}

type rangeAcc struct {
	n             int
	min, max, sum float64
}

func (a *rangeAcc) add(v Number) {
	if !v.Valid() {
		return
	}
	f := v.Float()
	if a.n == 0 || f < a.min {
		a.min = f
	}
	if a.n == 0 || f > a.max {
		a.max = f
	}
	a.sum += f
	a.n++
}

func (a *rangeAcc) result() *Range {
	if a.n == 0 {
		return nil
	}
	round := func(f float64) float64 { return math.Round(f*100) / 100 }
	return &Range{Min: round(a.min), Avg: round(a.sum / float64(a.n)), Max: round(a.max)}
}

// Summarize aggregates s.
func Summarize(s *Status) Summary {
	out := Summary{
		Model:        s.Model,
		Firmware:     s.Version,
		State:        s.CI.State,
		Operational:  s.CI.Operational(),
		Mode:         s.CI.Mode,
		ReinitReason: s.CI.ReinitReason,
		Uptime:       s.Uptime,
		ModemTime:    s.Now(),
		Events:       map[Kind]EventCount{},
	}

	out.Downstream = group(s.Downstream, DSChannel.InUse, DSChannel.Locked, func(c DSChannel) Number { return c.Power })
	var snr rangeAcc
	var corr, uncorr int64
	for _, c := range s.Downstream {
		if c.Locked() {
			snr.add(Number(c.SNR()))
		}
		corr += c.Correctable
		uncorr += c.Uncorrectable
	}
	out.Downstream.SNR = snr.result()
	if len(s.Downstream) > 0 {
		out.Downstream.Correctable, out.Downstream.Uncorrectable = &corr, &uncorr
	}
	out.OFDM = group(s.OFDM, OFDMChannel.InUse, OFDMChannel.Locked, func(c OFDMChannel) Number { return c.Power })
	out.Upstream = group(s.Upstream, USChannel.InUse, USChannel.Locked, func(c USChannel) Number { return c.Power })
	out.OFDMA = group(s.OFDMA, OFDMAChannel.InUse, OFDMAChannel.Locked, func(c OFDMAChannel) Number { return c.Power })

	now := s.Now()
	for _, e := range s.Events() {
		ec := out.Events[e.Kind]
		ec.Total++
		if !e.Time.IsZero() {
			if !now.IsZero() && now.Sub(e.Time) <= time.Hour && !e.Time.After(now) {
				ec.LastHour++
			}
			if ec.Last == nil || e.Time.After(*ec.Last) {
				t := e.Time
				ec.Last = &t
			}
		}
		out.Events[e.Kind] = ec
	}
	return out
}

// group counts slots, channels in use and locked channels, and the power range of the locked ones.
func group[T any](rows []T, inUse, isLocked func(T) bool, power func(T) Number) Group {
	g := Group{Slots: len(rows)}
	var pwr rangeAcc
	for _, c := range rows {
		if inUse(c) {
			g.Channels++
		}
		if isLocked(c) {
			g.Locked++
			pwr.add(power(c))
		}
	}
	g.Power = pwr.result()
	return g
}
