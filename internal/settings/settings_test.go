package settings

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/csobrinho/uci-inform/internal/publish"
)

const (
	mac = "00:00:5e:00:53:01"
	key = "000102030405060708090a0b0c0d0e0f"
)

func clearEnv(t *testing.T) {
	for _, k := range []string{"UCI_MAC", "UCI_AUTHKEY", "UCI_IFACE", "MQTT_URL", "MQTT_USER", "MQTT_PASSWORD"} {
		t.Setenv(k, "")
	}
}

func writeEnv(t *testing.T, mode os.FileMode, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	clearEnv(t)
	t.Setenv("UCI_MAC", mac)
	t.Setenv("UCI_AUTHKEY", key)
	s, err := Parse(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Source.MAC.String() != mac || s.Source.Iface != "eth8" || s.Source.Port != 8080 || s.Source.Timeout != 2*time.Minute || s.Source.Pcap != "" {
		t.Errorf("source = %+v", s.Source)
	}
	if len(s.Key) != 16 || s.Publish.Format != publish.Summary || s.Publish.MQTT.URL != "" {
		t.Errorf("settings = %+v", s)
	}
	if s.Publish.HA.ExpireAfter != 25*time.Minute || s.Publish.HA.BaseTopic != "uci-inform" || s.Publish.HA.DiscoveryPrefix != "homeassistant" {
		t.Errorf("ha = %+v", s.Publish.HA)
	}
	if s.Publish.MQTT.ClientID != "uci-inform-00005e005301" {
		t.Errorf("client id = %q", s.Publish.MQTT.ClientID)
	}
}

func TestEnvFile(t *testing.T) {
	clearEnv(t)
	path := writeEnv(t, 0o600,
		"# comment",
		"",
		"UCI_MAC="+mac,
		"export UCI_AUTHKEY="+key,
		"UCI_IFACE = eth9",
		`MQTT_URL="tcp://broker:1883"`,
		"MQTT_USER='ha'",
		"MQTT_PASSWORD=p=w#d",
	)
	s, err := Parse([]string{"-env-file", path}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	m := s.Publish.MQTT
	if s.Source.Iface != "eth9" || m.URL != "tcp://broker:1883" || m.Username != "ha" || m.Password != "p=w#d" || len(s.Key) != 16 {
		t.Errorf("iface %q mqtt %+v", s.Source.Iface, m)
	}

	// Process environment beats the file; flags beat both.
	t.Setenv("MQTT_USER", "env")
	t.Setenv("UCI_IFACE", "eth10")
	s, err = Parse([]string{"-env-file", path, "-iface", "eth11"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Publish.MQTT.Username != "env" || s.Source.Iface != "eth11" {
		t.Errorf("precedence: user %q iface %q", s.Publish.MQTT.Username, s.Source.Iface)
	}
}

func TestEnvFileErrors(t *testing.T) {
	clearEnv(t)
	for name, args := range map[string][]string{
		"missing":  {"-env-file", "/nonexistent/env"},
		"bad line": {"-env-file", writeEnv(t, 0o600, "UCI_MAC="+mac, "just text")},
	} {
		if _, err := Parse(args, io.Discard); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: err = %v, want ErrUsage", name, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	clearEnv(t)
	t.Setenv("UCI_AUTHKEY", key)
	for name, args := range map[string][]string{
		"no mac":          {},
		"bad mac":         {"-mac", "nope"},
		"eui64 mac":       {"-mac", "00:00:00:00:fe:80:00:00"},
		"bad output":      {"-mac", mac, "-output", "xml"},
		"bad port":        {"-mac", mac, "-port", "70000"},
		"zero port":       {"-mac", mac, "-port", "0"},
		"bad timeout":     {"-mac", mac, "-timeout", "0s"},
		"negative expire": {"-mac", mac, "-expire-after", "-1m"},
		"raw with mqtt":   {"-mac", mac, "-output", "raw", "-mqtt", "tcp://x:1883"},
		"missing keyfile": {"-mac", mac, "-key-file", "/nonexistent"},
		"unknown flag":    {"-nope"},
	} {
		var out strings.Builder
		if _, err := Parse(args, &out); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: err = %v, want ErrUsage", name, err)
		}
		if !strings.Contains(out.String(), "Usage:") {
			t.Errorf("%s: usage not printed", name)
		}
	}

	t.Setenv("UCI_AUTHKEY", "abc")
	if _, err := Parse([]string{"-mac", mac}, io.Discard); !errors.Is(err, ErrUsage) {
		t.Errorf("bad key: %v", err)
	}
	t.Setenv("UCI_AUTHKEY", "")
	if _, err := Parse([]string{"-mac", mac}, io.Discard); !errors.Is(err, ErrUsage) {
		t.Errorf("no key: %v", err)
	}
	// Raw output needs no key.
	if s, err := Parse([]string{"-mac", mac, "-output", "raw"}, io.Discard); err != nil || s.Key != nil {
		t.Errorf("raw without key: %v", err)
	}
}

func TestKeyFile(t *testing.T) {
	clearEnv(t)
	t.Setenv("UCI_AUTHKEY", "ffffffffffffffffffffffffffffffff")
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Parse([]string{"-mac", mac, "-key-file", p}, io.Discard)
	if err != nil || s.Key[0] != 0 || s.Key[15] != 0x0f {
		t.Errorf("key file must win over env: %v %x", err, s.Key)
	}
}

func TestHelpAndVersion(t *testing.T) {
	clearEnv(t)
	var out strings.Builder
	if _, err := Parse([]string{"-h"}, &out); !errors.Is(err, flag.ErrHelp) || !strings.Contains(out.String(), "-env-file") {
		t.Errorf("-h: %v", err)
	}
	// -version needs no other settings.
	if s, err := Parse([]string{"-version"}, io.Discard); err != nil || !s.Version {
		t.Errorf("-version: %+v %v", s, err)
	}
}
