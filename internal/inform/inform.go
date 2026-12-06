// Package inform decodes UniFi inform packets: the binary body a device POSTs to /inform.
//
// Layout (big endian):
//
//	0   magic "TNBU"
//	4   uint32 packet version (0)
//	8   [6]byte device MAC
//	14  uint16 flags
//	16  [16]byte IV / nonce
//	32  uint32 payload version (1)
//	36  uint32 payload length
//	40  payload: AES-128-CBC (PKCS#7) or AES-128-GCM (16-byte nonce, header as AAD),
//	    optionally zlib or snappy compressed, JSON when decrypted.
package inform

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/golang/snappy"
)

const (
	Magic      = "TNBU"
	HeaderSize = 40

	FlagEncrypted = 0x01
	FlagZlib      = 0x02
	FlagSnappy    = 0x04
	FlagGCM       = 0x08

	// MaxPayload caps the decompressed payload. UCI informs are ~20 KiB.
	MaxPayload = 4 << 20

	// DefaultKey is the key devices use before adoption.
	DefaultKey = "ba86f2bbe107c7c57eb5f2690775c712"
)

var (
	// ErrNotInform: the body is not an inform packet (bad magic, short, unknown version).
	ErrNotInform = errors.New("not an inform packet")
	// ErrDecrypt: authentication/decryption failed. With AES-GCM this almost always means the
	// key is wrong, e.g. the device was re-adopted and got a new x_authkey.
	ErrDecrypt = errors.New("decryption failed (wrong key?)")
	// ErrCorrupt: decrypted fine but the payload could not be decompressed or is too large.
	ErrCorrupt = errors.New("corrupt payload")
)

// Header is the fixed 40-byte inform header.
type Header struct {
	Version        uint32
	MAC            net.HardwareAddr
	Flags          uint16
	IV             []byte
	PayloadVersion uint32
	PayloadLength  uint32
}

// ParseKey decodes a 32-character hex AES-128 key.
func ParseKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(s)
	if err != nil || len(k) != 16 {
		return nil, fmt.Errorf("inform: key must be 32 hex characters (AES-128)")
	}
	return k, nil
}

// ParseHeader parses and validates the header of raw.
func ParseHeader(raw []byte) (*Header, error) {
	if len(raw) < HeaderSize {
		return nil, fmt.Errorf("%w: %d bytes, need at least %d", ErrNotInform, len(raw), HeaderSize)
	}
	if string(raw[0:4]) != Magic {
		return nil, fmt.Errorf("%w: bad magic %q", ErrNotInform, raw[0:4])
	}
	h := &Header{
		Version:        binary.BigEndian.Uint32(raw[4:8]),
		MAC:            net.HardwareAddr(bytes.Clone(raw[8:14])),
		Flags:          binary.BigEndian.Uint16(raw[14:16]),
		IV:             bytes.Clone(raw[16:32]),
		PayloadVersion: binary.BigEndian.Uint32(raw[32:36]),
		PayloadLength:  binary.BigEndian.Uint32(raw[36:40]),
	}
	if h.PayloadVersion != 1 {
		return nil, fmt.Errorf("%w: unsupported payload version %d", ErrNotInform, h.PayloadVersion)
	}
	if int(h.PayloadLength) != len(raw)-HeaderSize {
		return nil, fmt.Errorf("%w: header says %d payload bytes, got %d", ErrNotInform, h.PayloadLength, len(raw)-HeaderSize)
	}
	return h, nil
}

// Decode parses raw, decrypts it with key (16 bytes, see ParseKey) and returns the header and the JSON payload.
func Decode(raw, key []byte) (*Header, []byte, error) {
	h, err := ParseHeader(raw)
	if err != nil {
		return nil, nil, err
	}
	payload := raw[HeaderSize:]

	if h.Flags&FlagEncrypted != 0 {
		block, err := aes.NewCipher(key)
		if err != nil {
			return h, nil, fmt.Errorf("inform: %w", err)
		}
		if h.Flags&FlagGCM != 0 {
			gcm, err := cipher.NewGCMWithNonceSize(block, len(h.IV))
			if err != nil {
				return h, nil, fmt.Errorf("inform: %w", err)
			}
			payload, err = gcm.Open(nil, h.IV, payload, raw[:HeaderSize])
			if err != nil {
				return h, nil, ErrDecrypt
			}
		} else {
			if len(payload) == 0 || len(payload)%aes.BlockSize != 0 {
				return h, nil, fmt.Errorf("%w: CBC payload length %d", ErrDecrypt, len(payload))
			}
			out := make([]byte, len(payload))
			cipher.NewCBCDecrypter(block, h.IV).CryptBlocks(out, payload)
			if payload, err = unpad(out); err != nil {
				return h, nil, ErrDecrypt // Bad padding: almost always a wrong key.
			}
		}
	}

	switch {
	case h.Flags&FlagZlib != 0:
		zr, err := zlib.NewReader(bytes.NewReader(payload))
		if err != nil {
			return h, nil, fmt.Errorf("%w: zlib: %v", ErrCorrupt, err)
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, MaxPayload+1))
		if err != nil {
			return h, nil, fmt.Errorf("%w: zlib: %v", ErrCorrupt, err)
		}
		if len(out) > MaxPayload {
			return h, nil, fmt.Errorf("%w: payload larger than %d bytes", ErrCorrupt, MaxPayload)
		}
		payload = out
	case h.Flags&FlagSnappy != 0:
		n, err := snappy.DecodedLen(payload)
		if err != nil || n > MaxPayload {
			return h, nil, fmt.Errorf("%w: snappy length %d: %v", ErrCorrupt, n, err)
		}
		if payload, err = snappy.Decode(nil, payload); err != nil {
			return h, nil, fmt.Errorf("%w: snappy: %v", ErrCorrupt, err)
		}
	}
	return h, payload, nil
}

func unpad(b []byte) ([]byte, error) {
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, errors.New("bad padding")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("bad padding")
		}
	}
	return b[:len(b)-n], nil
}
