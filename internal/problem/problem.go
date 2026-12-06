// Package problem defines the stable, machine readable reason a run failed. It is published to
// Home Assistant as the "Problem" enum sensor, so values must not be renamed.
package problem

import (
	"context"
	"errors"
)

const (
	None           = "none"
	Config         = "config"          // Bad flags, key, MAC or input file.
	CaptureFailed  = "capture_failed"  // Interface missing, permission denied, socket error.
	NoInform       = "no_inform"       // No inform from the device within the timeout (modem offline/rebooting?).
	NotInform      = "not_inform"      // The device sent something that is not an inform packet.
	DecryptFailed  = "decrypt_failed"  // Wrong key: was the modem re-adopted?
	Corrupt        = "corrupt"         // Decrypted but not decompressible.
	ParseFailed    = "parse_failed"    // Not the expected UCI JSON.
	NotOperational = "not_operational" // Modem reachable but the cable interface is not Operational.
	Interrupted    = "interrupted"     // SIGINT/SIGTERM.
	Error          = "error"           // Anything else.
)

// All lists every code, for the Home Assistant enum options.
var All = []string{None, Config, CaptureFailed, NoInform, NotInform, DecryptFailed, Corrupt, ParseFailed, NotOperational, Interrupted, Error}

// Err is an error with a problem code.
type Err struct {
	Code string
	Err  error
}

func (e *Err) Error() string { return e.Err.Error() }
func (e *Err) Unwrap() error { return e.Err }

// Wrap attaches code to err.
func Wrap(code string, err error) error { return &Err{Code: code, Err: err} }

// Of returns the problem code for err: None for nil, the attached code if any.
func Of(err error) string {
	if err == nil {
		return None
	}
	var pe *Err
	if errors.As(err, &pe) {
		return pe.Code
	}
	if errors.Is(err, context.Canceled) {
		return Interrupted
	}
	return Error
}
