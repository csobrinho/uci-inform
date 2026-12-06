package inform_test

import (
	"bytes"
	"errors"
	"net"
	"testing"

	"github.com/csobrinho/uci-inform/internal/inform"
	"github.com/csobrinho/uci-inform/internal/inform/informtest"
)

var mac = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}

func TestDecode(t *testing.T) {
	key, err := inform.ParseKey(informtest.Key)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte(`{"model":"UCI"}`)
	for name, opt := range map[string]informtest.Options{
		"gcm zlib (UCI)": {},
		"gcm snappy":     {Snappy: true},
		"gcm plain":      {Plain: true},
		"cbc zlib":       {CBC: true},
		"cbc snappy":     {CBC: true, Snappy: true},
	} {
		t.Run(name, func(t *testing.T) {
			raw := informtest.Encode(informtest.Key, mac, plain, opt)
			h, got, err := inform.Decode(raw, key)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if !bytes.Equal(got, plain) {
				t.Errorf("payload = %q, want %q", got, plain)
			}
			if h.MAC.String() != mac.String() {
				t.Errorf("MAC = %s, want %s", h.MAC, mac)
			}
		})
	}
}

func TestDecodeErrors(t *testing.T) {
	key, _ := inform.ParseKey(informtest.Key)
	wrong, _ := inform.ParseKey("ffffffffffffffffffffffffffffffff")
	good := informtest.Encode(informtest.Key, mac, []byte(`{}`), informtest.Options{})
	cbc := informtest.Encode(informtest.Key, mac, []byte(`{"a":1}`), informtest.Options{CBC: true})

	tampered := bytes.Clone(good)
	tampered[len(tampered)-1] ^= 1
	badVersion := bytes.Clone(good)
	badVersion[35] = 2

	tests := []struct {
		name string
		raw  []byte
		key  []byte
		want error
	}{
		{"short", []byte("TNBU"), key, inform.ErrNotInform},
		{"bad magic", append([]byte("XXXX"), good[4:]...), key, inform.ErrNotInform},
		{"truncated", good[:len(good)-5], key, inform.ErrNotInform},
		{"payload version", badVersion, key, inform.ErrNotInform},
		{"wrong key gcm", good, wrong, inform.ErrDecrypt},
		{"wrong key cbc", cbc, wrong, inform.ErrDecrypt},
		{"tampered", tampered, key, inform.ErrDecrypt},
		{"http text", []byte("GET / HTTP/1.1\r\n\r\n0123456789012345678901234567890123456789"), key, inform.ErrNotInform},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := inform.Decode(tc.raw, tc.key); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDecodeCorrupt(t *testing.T) {
	key, _ := inform.ParseKey(informtest.Key)
	// Authenticates fine, but the payload flagged as zlib is not zlib.
	raw := informtest.Encode(informtest.Key, mac, []byte("not zlib"), informtest.Options{Plain: true, ExtraFlags: inform.FlagZlib})
	if _, _, err := inform.Decode(raw, key); !errors.Is(err, inform.ErrCorrupt) {
		t.Errorf("mislabelled compression: err = %v, want ErrCorrupt", err)
	}

	// Flipping a flag after encryption breaks GCM authentication (the header is the AAD).
	raw = informtest.Encode(informtest.Key, mac, []byte("{}"), informtest.Options{Plain: true})
	raw[15] |= inform.FlagZlib
	if _, _, err := inform.Decode(raw, key); !errors.Is(err, inform.ErrDecrypt) {
		t.Errorf("tampered header: err = %v, want ErrDecrypt", err)
	}

	// Zip bomb: decompresses beyond MaxPayload.
	big := bytes.Repeat([]byte{'a'}, inform.MaxPayload+1)
	raw = informtest.Encode(informtest.Key, mac, big, informtest.Options{})
	if _, _, err := inform.Decode(raw, key); !errors.Is(err, inform.ErrCorrupt) {
		t.Errorf("oversized payload: err = %v, want ErrCorrupt", err)
	}
}

func TestParseKey(t *testing.T) {
	for _, s := range []string{"", "abc", "zz0102030405060708090a0b0c0d0e0f", informtest.Key + "00"} {
		if _, err := inform.ParseKey(s); err == nil {
			t.Errorf("ParseKey(%q) succeeded", s)
		}
	}
	if _, err := inform.ParseKey(inform.DefaultKey); err != nil {
		t.Errorf("default key: %v", err)
	}
}
