// Package hass builds the Home Assistant MQTT discovery configs and the state/status payloads for a UCI.
//
// Topics (base defaults to "uci-inform", node is "uci_<mac>"):
//
//	<base>/<node>/status   every run: {"problem","detail","time"}            (retained)
//	<base>/<node>/state    successful decodes only: measurements, see State  (retained)
//	<discovery>/<component>/<node>/<id>/config                               (retained)
//
// All entities except "Last update" expire after Config.ExpireAfter, so they become unavailable
// when runs stop arriving.
package hass

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// Message is one MQTT publication.
type Message struct {
	Topic   string
	Payload []byte
	Retain  bool
}

// Config locates the topics.
type Config struct {
	DiscoveryPrefix string           // "homeassistant".
	BaseTopic       string           // "uci-inform".
	MAC             net.HardwareAddr // The modem's inform MAC.
	ExpireAfter     time.Duration    // 0 disables expiry.
	Problems        []string         // Options of the problem enum.
}

// Device describes the modem in the HA device registry. Empty fields are omitted.
type Device struct {
	Model        string
	ModelDisplay string
	Firmware     string
}

func (c Config) node() string { return "uci_" + strings.ReplaceAll(c.MAC.String(), ":", "") }

// StateTopic is where measurements are published.
func (c Config) StateTopic() string { return c.BaseTopic + "/" + c.node() + "/state" }

// StatusTopic is where the run outcome is published.
func (c Config) StatusTopic() string { return c.BaseTopic + "/" + c.node() + "/status" }

type source int

const (
	fromState source = iota
	fromStatus
)

type entity struct {
	component, id, name string
	src                 source
	value               string // Value template.
	attrs               string // JSON attributes template; to_json keeps our key order (Jinja tojson sorts).
	unit, devClass      string
	stateClass          string
	category            string // "diagnostic" or "", set by entities from primary.
	icon                string
	enum                bool // Options from Config.Problems.
	noExpire            bool
}

func group(prefix, label string, snr, codewords bool, powerMin, powerMax bool) []entity {
	es := []entity{{
		component: "sensor", id: prefix + "_locked", name: label + " locked channels", src: fromState,
		value: "{{ value_json." + prefix + ".locked }}", attrs: "{{ value_json." + prefix + ".attributes | to_json }}",
		stateClass: "measurement", icon: "mdi:lock",
	}}
	if powerMin {
		es = append(es, entity{component: "sensor", id: prefix + "_power_min", name: label + " power min", src: fromState,
			value: "{{ value_json." + prefix + ".power_min }}", unit: "dBmV", stateClass: "measurement", icon: "mdi:sine-wave"})
	}
	if powerMax {
		es = append(es, entity{component: "sensor", id: prefix + "_power_max", name: label + " power max", src: fromState,
			value: "{{ value_json." + prefix + ".power_max }}", unit: "dBmV", stateClass: "measurement", icon: "mdi:sine-wave"})
	}
	if snr {
		es = append(es,
			entity{component: "sensor", id: prefix + "_snr_min", name: label + " SNR min", src: fromState,
				value: "{{ value_json." + prefix + ".snr_min }}", unit: "dB", devClass: "signal_strength", stateClass: "measurement"},
			entity{component: "sensor", id: prefix + "_snr_avg", name: label + " SNR avg", src: fromState,
				value: "{{ value_json." + prefix + ".snr_avg }}", unit: "dB", devClass: "signal_strength", stateClass: "measurement"})
	}
	if codewords {
		es = append(es,
			entity{component: "sensor", id: prefix + "_correctable", name: label + " correctable codewords", src: fromState,
				value: "{{ value_json." + prefix + ".correctable }}", stateClass: "total_increasing", icon: "mdi:check-circle-outline"},
			entity{component: "sensor", id: prefix + "_uncorrectable", name: label + " uncorrectable codewords", src: fromState,
				value: "{{ value_json." + prefix + ".uncorrectable }}", stateClass: "total_increasing", icon: "mdi:alert-circle-outline"})
	}
	return es
}

// primary are the entities that show at a glance whether the connection is healthy: is it up, did the
// run work, are all channels locked, is the signal good, are errors or ranging failures piling up.
// Everything else is a diagnostic, for working out why.
var primary = map[string]bool{
	"binary_sensor/online":    true, // Cable interface operational.
	"binary_sensor/problem":   true, // The run itself failed (capture, key, parse...).
	"sensor/ds_locked":        true, // Locked vs in-use channels (attributes).
	"sensor/ofdm_locked":      true,
	"sensor/us_locked":        true,
	"sensor/ofdma_locked":     true,
	"sensor/ds_snr_min":       true, // Worst downstream channel.
	"sensor/ds_power_min":     true, // Weak downstream signal.
	"sensor/ds_power_max":     true, // Too hot downstream signal.
	"sensor/us_power_max":     true, // Modem shouting to reach the CMTS: attenuation or noise.
	"sensor/ds_uncorrectable": true, // Lost data.
	"sensor/t3_timeout_1h":    true, // Upstream ranging failures, the classic symptom of a bad line.
}

func entities() []entity {
	es := []entity{
		// Run outcome.
		{component: "sensor", id: "problem", name: "Problem", src: fromStatus, enum: true,
			value: "{{ value_json.problem }}", attrs: "{{ {'detail': value_json.detail, 'last_attempt': value_json.time} | to_json }}",
			devClass: "enum", icon: "mdi:alert-outline"},
		{component: "binary_sensor", id: "problem", name: "Problem", src: fromStatus,
			value: "{{ 'OFF' if value_json.problem == 'none' else 'ON' }}", devClass: "problem"},
		{component: "sensor", id: "last_update", name: "Last update", src: fromState, noExpire: true,
			value: "{{ value_json.time }}", devClass: "timestamp"},

		// Connection.
		{component: "binary_sensor", id: "online", name: "Online", src: fromState,
			value: "{{ 'ON' if value_json.online else 'OFF' }}", devClass: "connectivity"},
		{component: "sensor", id: "cable_state", name: "Cable state", src: fromState,
			value: "{{ value_json.cable_state }}", icon: "mdi:cable-data"},
		{component: "sensor", id: "last_boot", name: "Last boot", src: fromState,
			value: "{{ value_json.last_boot }}", devClass: "timestamp"},
		{component: "sensor", id: "reinit_reason", name: "Reinit reason", src: fromState,
			value: "{{ value_json.reinit_reason }}", icon: "mdi:restart"},
		{component: "sensor", id: "docsis_mode", name: "DOCSIS mode", src: fromState,
			value: "{{ value_json.mode }}", icon: "mdi:information-outline"},
	}
	es = append(es, group("ds", "Downstream", true, true, true, true)...)
	es = append(es, group("ofdm", "OFDM downstream", false, false, true, true)...)
	es = append(es, group("us", "Upstream", false, false, false, true)...)
	es = append(es, group("ofdma", "OFDMA upstream", false, false, false, true)...)

	for _, ev := range []struct{ key, name string }{
		{"t3_timeout", "T3 timeouts (1h)"},
		{"t4_timeout", "T4 timeouts (1h)"},
		{"sync_loss", "Sync losses (1h)"},
		{"profile_change", "Profile changes (1h)"},
	} {
		es = append(es, entity{component: "sensor", id: ev.key + "_1h", name: ev.name, src: fromState,
			value: "{{ value_json.events." + ev.key + " }}", stateClass: "measurement", icon: "mdi:alert-decagram-outline"})
	}
	es = append(es, entity{component: "sensor", id: "last_critical_event", name: "Last critical event", src: fromState,
		value: "{{ value_json.last_critical.text if value_json.last_critical else None }}",
		attrs: "{{ (value_json.last_critical or {}) | to_json }}", icon: "mdi:message-alert-outline"})

	for i := range es {
		if !primary[es[i].component+"/"+es[i].id] {
			es[i].category = "diagnostic"
		}
	}
	return es
}

// Discovery returns the discovery configs. With statusOnly, only the entities fed by the status
// topic are returned (used when a run failed before the device info was known).
func (c Config) Discovery(dev Device, statusOnly bool) []Message {
	node := c.node()
	device := map[string]any{
		"identifiers":  []string{node},
		"connections":  [][]string{{"mac", c.MAC.String()}},
		"name":         "UniFi UCI",
		"manufacturer": "Ubiquiti",
	}
	if dev.ModelDisplay != "" {
		device["model"] = dev.ModelDisplay
	}
	if dev.Model != "" {
		device["model_id"] = dev.Model
	}
	if dev.Firmware != "" {
		device["sw_version"] = dev.Firmware
	}

	var out []Message
	for _, e := range entities() {
		if statusOnly && e.src != fromStatus {
			continue
		}
		cfg := map[string]any{
			"name":            e.name,
			"unique_id":       node + "_" + e.id,
			"has_entity_name": true,
			"device":          device,
			"value_template":  e.value,
			"origin":          map[string]any{"name": "uci-inform"},
		}
		if e.src == fromState {
			cfg["state_topic"] = c.StateTopic()
		} else {
			cfg["state_topic"] = c.StatusTopic()
		}
		if e.attrs != "" {
			cfg["json_attributes_topic"] = cfg["state_topic"]
			cfg["json_attributes_template"] = e.attrs
		}
		for k, v := range map[string]string{
			"unit_of_measurement": e.unit, "device_class": e.devClass, "state_class": e.stateClass,
			"entity_category": e.category, "icon": e.icon,
		} {
			if v != "" {
				cfg[k] = v
			}
		}
		if e.enum {
			cfg["options"] = c.Problems
		}
		if c.ExpireAfter > 0 && !e.noExpire {
			cfg["expire_after"] = int(c.ExpireAfter.Seconds())
		}
		b, err := json.Marshal(cfg)
		if err != nil {
			panic(fmt.Sprintf("hass: marshal discovery for %s: %v", e.id, err)) // Static data: cannot fail.
		}
		out = append(out, Message{
			Topic:   fmt.Sprintf("%s/%s/%s/%s/config", c.DiscoveryPrefix, e.component, node, e.id),
			Payload: b,
			Retain:  true,
		})
	}
	return out
}

// Status is the payload of the status topic.
type Status struct {
	Problem string    `json:"problem"`
	Detail  string    `json:"detail"`
	Time    time.Time `json:"time"`
}

// StatusMessage returns the status publication for a run.
func (c Config) StatusMessage(problemCode, detail string, at time.Time) Message {
	b, _ := json.Marshal(Status{Problem: problemCode, Detail: truncate(detail, 255), Time: at.UTC().Truncate(time.Second)})
	return Message{Topic: c.StatusTopic(), Payload: b, Retain: true}
}

// StateMessage returns the state publication.
func (c Config) StateMessage(s *State) Message {
	b, err := json.Marshal(s)
	if err != nil {
		panic(fmt.Sprintf("hass: marshal state: %v", err)) // Only finite floats and plain types.
	}
	return Message{Topic: c.StateTopic(), Payload: b, Retain: true}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
