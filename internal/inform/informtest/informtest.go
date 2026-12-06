// Package informtest builds synthetic inform packets for tests.
package informtest

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"

	"github.com/golang/snappy"
)

// Key is a test-only AES key. It is not any device's key.
const Key = "000102030405060708090a0b0c0d0e0f"

// Options selects the packet encoding. The zero value is what the UCI sends: AES-GCM + zlib.
type Options struct {
	CBC    bool // AES-CBC instead of AES-GCM.
	Snappy bool // Snappy instead of zlib.
	Plain  bool // No compression.
	// ExtraFlags are OR-ed into the header flags before encryption (e.g. to mislabel the compression).
	ExtraFlags uint16
}

// Encode builds an inform packet for mac carrying plaintext, encrypted with keyHex.
func Encode(keyHex string, mac net.HardwareAddr, plaintext []byte, opt Options) []byte {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		panic(err)
	}
	flags := uint16(0x01)
	payload := plaintext
	switch {
	case opt.Plain:
	case opt.Snappy:
		flags |= 0x04
		payload = snappy.Encode(nil, plaintext)
	default:
		flags |= 0x02
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		if _, err := zw.Write(plaintext); err != nil {
			panic(err) // bytes.Buffer writes cannot fail.
		}
		if err := zw.Close(); err != nil {
			panic(err)
		}
		payload = z.Bytes()
	}
	flags |= opt.ExtraFlags
	if !opt.CBC {
		flags |= 0x08
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	iv := bytes.Repeat([]byte{0x42}, 16)
	hdr := make([]byte, 40)
	copy(hdr[0:4], "TNBU")
	copy(hdr[8:14], mac)
	binary.BigEndian.PutUint16(hdr[14:16], flags)
	copy(hdr[16:32], iv)
	binary.BigEndian.PutUint32(hdr[32:36], 1)

	var ct []byte
	if opt.CBC {
		n := aes.BlockSize - len(payload)%aes.BlockSize
		padded := append(bytes.Clone(payload), bytes.Repeat([]byte{byte(n)}, n)...)
		ct = make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	} else {
		gcm, err := cipher.NewGCMWithNonceSize(block, 16)
		if err != nil {
			panic(err)
		}
		binary.BigEndian.PutUint32(hdr[36:40], uint32(len(payload)+gcm.Overhead()))
		ct = gcm.Seal(nil, iv, payload, hdr)
	}
	binary.BigEndian.PutUint32(hdr[36:40], uint32(len(ct)))
	return append(hdr, ct...)
}

// Request wraps body in the HTTP request a device sends.
func Request(body []byte) []byte {
	return append([]byte(fmt.Sprintf("POST /inform HTTP/1.1\r\nHost: unifi:8080\r\nContent-Type: application/x-binary\r\nContent-Length: %d\r\n\r\n", len(body))), body...)
}
