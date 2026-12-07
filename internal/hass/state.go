package hass

import (
	"math"
	"sort"
	"time"

	"github.com/csobrinho/uci-inform/internal/uci"
)

// State is the payload of the state topic. Every key is always present (null when unknown) so the
// value templates never hit an undefined key; HA shows a null ("None") value as unknown.
type State struct {
	Time         time.Time      `json:"time"` // When the inform was captured.
	Online       bool           `json:"online"`
	CableState   string         `json:"cable_state"`
	Mode         string         `json:"mode"`
	ReinitReason string         `json:"reinit_reason"`
	Firmware     string         `json:"firmware"`
	LastBoot     *time.Time     `json:"last_boot"`
	DS           Group          `json:"ds"`
	OFDM         Group          `json:"ofdm"`
	US           Group          `json:"us"`
	OFDMA        Group          `json:"ofdma"`
	Events       map[string]int `json:"events"` // Events of each kind in the last hour.
	LastCritical *Event         `json:"last_critical"`
}

// Group is one channel table. Power/SNR cover locked channels only; codewords are cumulative since
// the modem booted (SC-QAM downstream only).
type Group struct {
	Locked        int        `json:"locked"`
	PowerMin      *float64   `json:"power_min"`
	PowerAvg      *float64   `json:"power_avg"`
	PowerMax      *float64   `json:"power_max"`
	SNRMin        *float64   `json:"snr_min"`
	SNRAvg        *float64   `json:"snr_avg"`
	Correctable   *int64     `json:"correctable"`
	Uncorrectable *int64     `json:"uncorrectable"`
	Attributes    Attributes `json:"attributes"`
}

// Attributes are exposed as the HA attributes of the "<group> locked channels" sensor.
type Attributes struct {
	Channels int       `json:"channels"` // Channels in use (assigned by the CMTS).
	Slots    int       `json:"slots"`    // Table size (hardware capacity), including unused slots.
	List     []Channel `json:"channel_list"`
}

// Channel statuses: every hardware slot is listed, so a template can tell an unused slot from a
// channel that lost lock.
const (
	statusLocked    = "locked"
	statusNotLocked = "not_locked"
	statusUnused    = "unused" // No channel assigned; the values are null.
)

// Channel is one slot of a channel table.
type Channel struct {
	ID            int      `json:"id"`
	Status        string   `json:"status"` // locked, not_locked or unused.
	Locked        bool     `json:"locked"`
	FreqMHz       *float64 `json:"freq_mhz"`
	PowerDBmV     *float64 `json:"power_dbmv"`
	SNRdB         *float64 `json:"snr_db,omitempty"`
	Modulation    string   `json:"modulation,omitempty"`
	Type          string   `json:"type,omitempty"`
	Correctable   *int64   `json:"correctable,omitempty"`
	Uncorrectable *int64   `json:"uncorrectable,omitempty"`
}

// Event is the most recent critical DOCSIS event.
type Event struct {
	Time time.Time `json:"time"`
	Kind string    `json:"kind"`
	Text string    `json:"text"`
}

// eventKinds are the kinds published as "<kind>_1h" sensors.
var eventKinds = []uci.Kind{uci.KindT3Timeout, uci.KindT4Timeout, uci.KindSyncLoss, uci.KindProfileChange}

func num(n uci.Number) *float64 {
	if !n.Valid() {
		return nil
	}
	f := n.Float()
	return &f
}

func fromRange(r *uci.Range) (min, avg, max *float64) {
	if r == nil {
		return nil, nil, nil
	}
	return &r.Min, &r.Avg, &r.Max
}

// NewState builds the state payload from a parsed status captured at captured.
func NewState(st *uci.Status, captured time.Time) *State {
	sum := uci.Summarize(st)
	s := &State{
		Time:         captured.UTC().Truncate(time.Second),
		Online:       sum.Operational,
		CableState:   sum.State,
		Mode:         sum.Mode,
		ReinitReason: sum.ReinitReason,
		Firmware:     sum.Firmware,
		Events:       map[string]int{},
	}
	if now := st.Now(); !now.IsZero() && st.Uptime > 0 {
		// Rounded so the timestamp does not jitter by a second between runs.
		b := now.Add(-time.Duration(st.Uptime) * time.Second).UTC().Round(time.Minute)
		s.LastBoot = &b
	}

	fill := func(g *Group, sg uci.Group) {
		g.Locked = sg.Locked
		g.PowerMin, g.PowerAvg, g.PowerMax = fromRange(sg.Power)
		if sg.SNR != nil {
			g.SNRMin, g.SNRAvg = &sg.SNR.Min, &sg.SNR.Avg
		}
		g.Correctable, g.Uncorrectable = sg.Correctable, sg.Uncorrectable
		g.Attributes = Attributes{Channels: sg.Channels, Slots: sg.Slots, List: []Channel{}}
	}
	fill(&s.DS, sum.Downstream)
	fill(&s.OFDM, sum.OFDM)
	fill(&s.US, sum.Upstream)
	fill(&s.OFDMA, sum.OFDMA)

	for _, c := range st.Downstream {
		ch := slot(c.ID, c.InUse(), c.Locked())
		if c.InUse() {
			snr := math.Round(c.SNR()*10) / 10
			corr, uncorr := c.Correctable, c.Uncorrectable
			ch.FreqMHz, ch.PowerDBmV, ch.SNRdB, ch.Modulation = num(c.Freq), num(c.Power), &snr, c.Modulation
			ch.Correctable, ch.Uncorrectable = &corr, &uncorr
		}
		s.DS.Attributes.List = append(s.DS.Attributes.List, ch)
	}
	for _, c := range st.OFDM {
		ch := slot(c.ID, c.InUse(), c.Locked())
		if c.InUse() {
			ch.FreqMHz, ch.PowerDBmV = num(c.Freq), num(c.Power)
		}
		s.OFDM.Attributes.List = append(s.OFDM.Attributes.List, ch)
	}
	for _, c := range st.Upstream {
		ch := slot(c.ID, c.InUse(), c.Locked())
		if c.InUse() {
			ch.FreqMHz, ch.PowerDBmV, ch.Modulation, ch.Type = num(c.Freq), num(c.Power), c.Modulation, c.Type
		}
		s.US.Attributes.List = append(s.US.Attributes.List, ch)
	}
	for _, c := range st.OFDMA {
		ch := slot(c.ID, c.InUse(), c.Locked())
		if c.InUse() {
			ch.FreqMHz, ch.PowerDBmV = num(c.Freq), num(c.Power)
		}
		s.OFDMA.Attributes.List = append(s.OFDMA.Attributes.List, ch)
	}
	for _, g := range []*Group{&s.DS, &s.OFDM, &s.US, &s.OFDMA} {
		sort.Slice(g.Attributes.List, func(i, j int) bool { return g.Attributes.List[i].ID < g.Attributes.List[j].ID })
	}

	for _, k := range eventKinds {
		s.Events[string(k)] = sum.Events[k].LastHour
	}
	for _, e := range st.Events() {
		if e.Level == "Critical" && !e.Time.IsZero() && (s.LastCritical == nil || !e.Time.Before(s.LastCritical.Time)) {
			s.LastCritical = &Event{Time: e.Time, Kind: string(e.Kind), Text: truncate(e.Text, 255)}
		}
	}
	return s
}

// slot starts the channel_list row of one table slot; the caller fills the values of an in-use one.
func slot(id int, inUse, locked bool) Channel {
	status := statusUnused
	switch {
	case locked:
		status = statusLocked
	case inUse:
		status = statusNotLocked
	}
	return Channel{ID: id, Status: status, Locked: locked}
}
