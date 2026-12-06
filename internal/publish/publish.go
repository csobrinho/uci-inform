// Package publish reports the outcome of a run: to stdout in the chosen format, and to Home Assistant
// over MQTT when a broker is configured.
package publish

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/csobrinho/uci-inform/internal/capture"
	"github.com/csobrinho/uci-inform/internal/hass"
	"github.com/csobrinho/uci-inform/internal/mqttpub"
	"github.com/csobrinho/uci-inform/internal/problem"
	"github.com/csobrinho/uci-inform/internal/uci"
)

// Format is what is written to stdout.
type Format string

const (
	Summary Format = "summary" // uci.Summarize as indented JSON.
	Status  Format = "status"  // The decrypted inform payload.
	Raw     Format = "raw"     // The inform packet as captured (no key needed).
	None    Format = "none"
)

// Formats lists the valid formats.
var Formats = []Format{Summary, Status, Raw, None}

// Config says where to publish.
type Config struct {
	Format Format
	MQTT   mqttpub.Options // URL empty: MQTT disabled.
	HA     hass.Config
}

// Outcome is everything a run produced. Fields are nil when the run failed before producing them.
type Outcome struct {
	Inform  *capture.Inform
	Payload []byte      // Decrypted payload.
	Status  *uci.Status // Parsed payload.
	Err     error       // nil, or an error carrying a problem code.
}

// Publish writes the outcome to w and, when configured, to MQTT. Only MQTT errors are returned:
// stdout is best effort.
func Publish(ctx context.Context, cfg Config, w io.Writer, o Outcome) error {
	if err := write(w, cfg.Format, o); err != nil {
		slog.Warn("writing stdout", "err", err)
	}
	if cfg.MQTT.URL == "" {
		return nil
	}
	if err := mqttpub.Publish(ctx, cfg.MQTT, messages(cfg.HA, o)); err != nil {
		return fmt.Errorf("mqtt: %w", err)
	}
	slog.Debug("published to mqtt", "state", o.Status != nil)
	return nil
}

func write(w io.Writer, f Format, o Outcome) error {
	switch {
	case f == Raw && o.Inform != nil:
		_, err := w.Write(o.Inform.Body)
		return err
	case f == Status && o.Payload != nil:
		_, err := w.Write(append(o.Payload, '\n'))
		return err
	case f == Summary && o.Status != nil:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(uci.Summarize(o.Status))
	}
	return nil
}

// messages builds discovery, status and (when decoded) state messages.
func messages(ha hass.Config, o Outcome) []hass.Message {
	var msgs []hass.Message
	at := o.at()
	if o.Status != nil {
		msgs = append(msgs, ha.Discovery(hass.Device{Model: o.Status.Model, ModelDisplay: o.Status.ModelDisplay, Firmware: o.Status.Version}, false)...)
		msgs = append(msgs, ha.StateMessage(hass.NewState(o.Status, at)))
	} else {
		// Device info unknown: only (re)announce the problem entities so a failing first run is visible.
		msgs = append(msgs, ha.Discovery(hass.Device{}, true)...)
	}
	detail := ""
	if o.Err != nil {
		detail = o.Err.Error()
	}
	return append(msgs, ha.StatusMessage(problem.Of(o.Err), detail, at))
}

// at is when the modem reported: the capture time of its inform, or now if there was none.
func (o Outcome) at() time.Time {
	if o.Inform != nil && !o.Inform.Time.IsZero() {
		return o.Inform.Time
	}
	return time.Now()
}
