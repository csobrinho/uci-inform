package uci

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// Number is a float64 that decodes from JSON numbers and from numeric strings, which the UCI uses
// for most values, often space padded: " 495.0", "-40.9", "42.27". Empty or non-numeric values
// decode to NaN; check Valid before use. A missing field stays 0.
type Number float64

func (n *Number) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		s = strings.TrimSpace(str)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil { // Includes "null", "", "N/A".
		*n = Number(math.NaN())
		return nil
	}
	*n = Number(f)
	return nil
}

// Valid reports whether the value was numeric.
func (n Number) Valid() bool { return !math.IsNaN(float64(n)) }

// Float returns the value as a float64 (NaN when not Valid).
func (n Number) Float() float64 { return float64(n) }
