// Package settings parses the command line, the environment and an optional env file.
//
// A value comes from its flag, then the process environment, then -env-file:
//
//	UCI_MAC, UCI_AUTHKEY, UCI_IFACE, MQTT_URL, MQTT_USER, MQTT_PASSWORD
package settings

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/csobrinho/uci-inform/internal/capture"
	"github.com/csobrinho/uci-inform/internal/hass"
	"github.com/csobrinho/uci-inform/internal/inform"
	"github.com/csobrinho/uci-inform/internal/mqttpub"
	"github.com/csobrinho/uci-inform/internal/problem"
	"github.com/csobrinho/uci-inform/internal/publish"
)

// ErrUsage is returned (wrapped) for invalid flags or settings; the usage has been printed.
var ErrUsage = errors.New("usage")

// Settings is everything a run needs.
type Settings struct {
	Source  capture.Source
	Key     []byte // The modem's x_authkey; nil only with -output raw.
	Publish publish.Config
	Debug   bool
	Version bool // Print the version and exit.
}

type flags struct {
	envFile, iface, mac, pcap, keyFile, output string
	mqttURL, mqttUser, topic, discovery        string
	port                                       uint
	timeout, expire                            time.Duration
	debug, version                             bool
}

// Parse parses args. On flag.ErrHelp or ErrUsage the usage has already been written to out.
func Parse(args []string, out io.Writer) (*Settings, error) {
	fs := flag.NewFlagSet("uci-inform", flag.ContinueOnError)
	fs.SetOutput(out)
	var f flags
	fs.StringVar(&f.envFile, "env-file", "", "read settings (KEY=VALUE lines) from this file; keep it mode 600")
	fs.StringVar(&f.iface, "iface", "", "network interface to capture on (env UCI_IFACE, default eth8)")
	fs.StringVar(&f.mac, "mac", "", "modem MAC address as seen on the wire (env UCI_MAC)")
	fs.UintVar(&f.port, "port", 8080, "inform TCP port")
	fs.StringVar(&f.pcap, "pcap", "", "read a tcpdump pcap/pcapng file instead of capturing live ('-' for stdin)")
	fs.DurationVar(&f.timeout, "timeout", 2*time.Minute, "live mode: give up if no inform arrives in this time")
	fs.StringVar(&f.keyFile, "key-file", "", "file holding the modem's x_authkey (default: env UCI_AUTHKEY)")
	fs.StringVar(&f.output, "output", string(publish.Summary), "stdout: summary (JSON), status (full decoded JSON), raw (inform packet bytes), none")
	fs.StringVar(&f.mqttURL, "mqtt", "", "MQTT broker, e.g. tcp://homeassistant.local:1883 (env MQTT_URL); password from env MQTT_PASSWORD")
	fs.StringVar(&f.mqttUser, "mqtt-user", "", "MQTT username (env MQTT_USER)")
	fs.StringVar(&f.topic, "mqtt-topic", "uci-inform", "MQTT base topic")
	fs.StringVar(&f.discovery, "discovery-prefix", "homeassistant", "Home Assistant MQTT discovery prefix")
	fs.DurationVar(&f.expire, "expire-after", 25*time.Minute, "Home Assistant marks entities unavailable after this long without an update (0 disables); use ~2.5x the run interval")
	fs.BoolVar(&f.debug, "debug", false, "debug logging")
	fs.BoolVar(&f.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s -mac <modem MAC> [-pcap file] [-mqtt url] [flags]\n       %s install|uninstall [-h]\n\nCaptures one inform from a UniFi Cable Internet modem, decrypts it, prints it and optionally publishes it to Home Assistant.\n\n", fs.Name(), fs.Name())
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if f.version {
		return &Settings{Version: true}, nil
	}
	s, err := build(f)
	if err != nil {
		fmt.Fprintf(out, "error: %v\n\n", err)
		fs.Usage()
		return nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	return s, nil
}

func build(f flags) (*Settings, error) {
	env, err := readEnvFile(f.envFile)
	if err != nil {
		return nil, err
	}
	s := &Settings{Debug: f.debug, Source: capture.Source{
		Port: uint16(f.port), Pcap: f.pcap, Timeout: f.timeout, Iface: env.pick(f.iface, "UCI_IFACE", "eth8"),
	}}

	mac := env.pick(f.mac, "UCI_MAC", "")
	if mac == "" {
		return nil, errors.New("-mac (or UCI_MAC) is required")
	}
	if s.Source.MAC, err = net.ParseMAC(mac); err != nil || len(s.Source.MAC) != 6 {
		return nil, fmt.Errorf("invalid MAC %q", mac)
	}
	if f.port == 0 || f.port > 65535 {
		return nil, fmt.Errorf("invalid -port %d", f.port)
	}
	if f.timeout <= 0 {
		return nil, errors.New("-timeout must be positive")
	}
	format := publish.Format(f.output)
	if !slices.Contains(publish.Formats, format) {
		return nil, fmt.Errorf("invalid -output %q", f.output)
	}

	keyHex := env.get("UCI_AUTHKEY")
	if f.keyFile != "" {
		b, err := os.ReadFile(f.keyFile)
		if err != nil {
			return nil, fmt.Errorf("reading -key-file: %w", err)
		}
		keyHex = strings.TrimSpace(string(b))
	}
	switch {
	case keyHex != "":
		if s.Key, err = inform.ParseKey(keyHex); err != nil {
			return nil, err
		}
	case format != publish.Raw:
		return nil, errors.New("no key: set UCI_AUTHKEY or -key-file (the modem's x_authkey)")
	}

	if f.expire < 0 {
		return nil, errors.New("-expire-after must not be negative")
	}
	s.Publish = publish.Config{
		Format: format,
		MQTT: mqttpub.Options{
			URL:      env.pick(f.mqttURL, "MQTT_URL", ""),
			Username: env.pick(f.mqttUser, "MQTT_USER", ""),
			Password: env.get("MQTT_PASSWORD"),
			ClientID: "uci-inform-" + strings.ReplaceAll(s.Source.MAC.String(), ":", ""),
		},
		HA: hass.Config{DiscoveryPrefix: f.discovery, BaseTopic: f.topic, MAC: s.Source.MAC, ExpireAfter: f.expire, Problems: problem.All},
	}
	if s.Publish.MQTT.URL != "" && format == publish.Raw {
		return nil, errors.New("-output raw cannot be combined with MQTT")
	}
	return s, nil
}
