package uci

import (
	"regexp"
	"strings"
	"time"
)

// Kind classifies DOCSIS events that matter for connection quality.
type Kind string

const (
	KindT3Timeout       Kind = "t3_timeout"       // No ranging response: upstream trouble.
	KindT4Timeout       Kind = "t4_timeout"       // No station maintenance opportunity: the modem re-registers.
	KindRangingAborted  Kind = "ranging_aborted"  // Ranging retries exhausted / aborted.
	KindSyncLoss        Kind = "sync_loss"        // Lost downstream timing sync.
	KindMDDLost         Kind = "mdd_lost"         // Lost MAC Domain Descriptor: downstream trouble.
	KindProfileChange   Kind = "profile_change"   // OFDM(A) profile change (CMTS adapting to noise).
	KindPowerAdjustment Kind = "power_adjustment" // CMTS commanded power out of range.
	KindOther           Kind = "other"
)

// Event is one line of the DOCSIS event log.
type Event struct {
	Time  time.Time // In the modem's time zone; zero if the line had no parsable timestamp.
	Level string    // "Critical", "Error", "Warning", "Notice", ...
	Text  string    // Message without the trailing ";CM-MAC=...;CMTS-MAC=..." details.
	Kind  Kind
}

// "04-06 10:37:01 : [Critical] No Ranging Response received - T3 time-out;CM-MAC=...;"
var eventRE = regexp.MustCompile(`^(\d{2})-(\d{2}) (\d{2}:\d{2}:\d{2}) : \[([A-Za-z]+)\] (.*)$`)

var kinds = []struct {
	substr string
	kind   Kind
}{
	{"t3 time", KindT3Timeout},
	{"t4 time", KindT4Timeout},
	{"retries exhausted", KindRangingAborted},
	{"ranging request retries", KindRangingAborted},
	{"aborted", KindRangingAborted},
	{"sync timing synchronization failure", KindSyncLoss},
	{"lost mdd", KindMDDLost},
	{"profile assignment change", KindProfileChange},
	{"profile config", KindProfileChange},
	{"power in excess", KindPowerAdjustment},
	{"commanded power", KindPowerAdjustment},
}

func classify(text string) Kind {
	t := strings.ToLower(text)
	for _, k := range kinds {
		if strings.Contains(t, k.substr) {
			return k.kind
		}
	}
	return KindOther
}

// ParseEvents parses the DOCSIS event log. Timestamps carry no year: the year of now (the modem's
// clock, see Status.Now) is used, or the previous year for dates after now (the log spans New Year).
// If now is zero, events get a zero Time.
func ParseEvents(log string, now time.Time) []Event {
	var out []Event
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := eventRE.FindStringSubmatch(line)
		if m == nil {
			out = append(out, Event{Text: line, Kind: classify(line)})
			continue
		}
		text := m[5]
		if i := strings.Index(text, ";CM-MAC="); i >= 0 {
			text = text[:i]
		}
		text = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), ";"))
		ev := Event{Level: m[4], Text: text, Kind: classify(text)}
		if !now.IsZero() {
			ev.Time = eventTime(m[1], m[2], m[3], now)
		}
		out = append(out, ev)
	}
	return out
}

func eventTime(month, day, clock string, now time.Time) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04:05", now.Format("2006")+"-"+month+"-"+day+" "+clock, now.Location())
	if err != nil {
		return time.Time{}
	}
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}
