package uci

import (
	"errors"
	"fmt"

	"github.com/csobrinho/uci-inform/internal/inform"
	"github.com/csobrinho/uci-inform/internal/problem"
)

// Decode decrypts an inform packet with key and parses its status. It returns the decrypted payload
// whenever decryption succeeded, even if parsing then failed. Errors carry a problem code.
func Decode(raw, key []byte) (*Status, []byte, error) {
	_, payload, err := inform.Decode(raw, key)
	switch {
	case errors.Is(err, inform.ErrDecrypt):
		return nil, nil, problem.Wrap(problem.DecryptFailed, err)
	case errors.Is(err, inform.ErrNotInform):
		return nil, nil, problem.Wrap(problem.NotInform, err)
	case err != nil:
		return nil, nil, problem.Wrap(problem.Corrupt, err)
	}
	st, err := Parse(payload)
	if err != nil {
		return nil, payload, problem.Wrap(problem.ParseFailed, err)
	}
	return st, payload, nil
}

// Check reports a problem when the cable interface is not operational.
func (s *Status) Check() error {
	if !s.CI.Operational() {
		return problem.Wrap(problem.NotOperational, fmt.Errorf("cable interface state is %q", s.CI.State))
	}
	return nil
}
