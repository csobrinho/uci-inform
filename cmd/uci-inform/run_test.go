package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/csobrinho/uci-inform/internal/capture/capturetest"
	"github.com/csobrinho/uci-inform/internal/inform/informtest"
	"github.com/csobrinho/uci-inform/internal/problem"
)

var devMAC = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}

// writePcap writes a capture holding one inform from mac carrying payload, and returns its path and the inform body.
func writePcap(t *testing.T, mac net.HardwareAddr, payload []byte) (string, []byte) {
	t.Helper()
	body := informtest.Encode(informtest.Key, mac, payload, informtest.Options{})
	f := capturetest.New(t, layers.LinkTypeEthernet)
	f.Conn(mac, 40000, informtest.Request(body), true, true, 1428, nil)
	path := filepath.Join(t.TempDir(), "uci.pcap")
	if err := os.WriteFile(path, f.Pcap(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, body
}

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../internal/uci/testdata/status.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunSummary(t *testing.T) {
	t.Setenv("UCI_AUTHKEY", informtest.Key)
	path, _ := writePcap(t, devMAC, fixture(t))
	code, out, errs := runCLI(t, "-mac", devMAC.String(), "-pcap", path)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var sum struct {
		Operational bool `json:"operational"`
		Downstream  struct {
			Locked int `json:"locked"`
		} `json:"downstream"`
	}
	if err := json.Unmarshal([]byte(out), &sum); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	if !sum.Operational || sum.Downstream.Locked != 29 {
		t.Errorf("summary = %+v", sum)
	}
}

func TestRunOutputs(t *testing.T) {
	payload := fixture(t)
	path, body := writePcap(t, devMAC, payload)

	t.Setenv("UCI_AUTHKEY", informtest.Key)
	code, out, errs := runCLI(t, "-mac", devMAC.String(), "-pcap", path, "-output", "status")
	if code != exitOK || strings.TrimSpace(out) != strings.TrimSpace(string(payload)) {
		t.Errorf("status: exit %d, %d bytes: %s", code, len(out), errs)
	}

	// Raw needs no key: it is how fixtures are captured.
	t.Setenv("UCI_AUTHKEY", "")
	code, out, errs = runCLI(t, "-mac", devMAC.String(), "-pcap", path, "-output", "raw")
	if code != exitOK || out != string(body) {
		t.Errorf("raw: exit %d, %d bytes: %s", code, len(out), errs)
	}

	// Key from a file.
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(informtest.Key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI(t, "-mac", devMAC.String(), "-pcap", path, "-key-file", keyFile); code != exitOK {
		t.Errorf("key file: exit %d: %s", code, errs)
	}
}

func TestRunProblems(t *testing.T) {
	notOperational := strings.Replace(string(fixture(t)), `"ci_state": "Operational"`, `"ci_state": "Ranging"`, 1)
	if notOperational == string(fixture(t)) {
		t.Fatal("fixture has no ci_state Operational")
	}
	okPath, _ := writePcap(t, devMAC, fixture(t))
	otherPath, _ := writePcap(t, net.HardwareAddr{2, 0, 0, 0, 0, 9}, fixture(t))
	notOpPath, _ := writePcap(t, devMAC, []byte(notOperational))
	notUCIPath, _ := writePcap(t, devMAC, []byte(`{"model":"U6-Pro"}`))

	tests := []struct {
		name    string
		key     string
		args    []string
		code    int
		problem string
	}{
		{"wrong key", "ffffffffffffffffffffffffffffffff", []string{"-pcap", okPath}, exitFailure, problem.DecryptFailed},
		{"no inform", informtest.Key, []string{"-pcap", otherPath}, exitFailure, problem.NoInform},
		{"not operational", informtest.Key, []string{"-pcap", notOpPath}, exitFailure, problem.NotOperational},
		{"not a UCI", informtest.Key, []string{"-pcap", notUCIPath}, exitFailure, problem.ParseFailed},
		{"missing file", informtest.Key, []string{"-pcap", "/nonexistent.pcap"}, exitFailure, problem.Config},
		{"live on missing interface", informtest.Key, []string{"-iface", "nonexistent0"}, exitFailure, problem.CaptureFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("UCI_AUTHKEY", tc.key)
			code, _, errs := runCLI(t, append([]string{"-mac", devMAC.String()}, tc.args...)...)
			if code != tc.code || !strings.Contains(errs, "problem="+tc.problem) {
				t.Errorf("exit %d, want %d with problem=%s; stderr:\n%s", code, tc.code, tc.problem, errs)
			}
		})
	}
}

func TestRunUsage(t *testing.T) {
	t.Setenv("UCI_AUTHKEY", informtest.Key)
	t.Setenv("UCI_MAC", "")
	for name, args := range map[string][]string{
		"no mac":       {},
		"bad mac":      {"-mac", "nope"},
		"bad output":   {"-mac", devMAC.String(), "-output", "xml"},
		"bad port":     {"-mac", devMAC.String(), "-port", "70000"},
		"bad timeout":  {"-mac", devMAC.String(), "-timeout", "0s"},
		"unknown flag": {"-nope"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
	t.Setenv("UCI_AUTHKEY", "abc")
	if code, _, _ := runCLI(t, "-mac", devMAC.String()); code != exitUsage {
		t.Errorf("bad key: exit %d, want %d", code, exitUsage)
	}
	t.Setenv("UCI_AUTHKEY", "")
	if code, _, _ := runCLI(t, "-mac", devMAC.String()); code != exitUsage {
		t.Errorf("no key: exit %d, want %d", code, exitUsage)
	}
	if code, out, _ := runCLI(t, "-version"); code != exitOK || out == "" {
		t.Errorf("-version: exit %d %q", code, out)
	}
}
