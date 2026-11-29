//go:build !race

package redact

import (
	"strings"
	"testing"
)

// TestTokenScannerWorkIsLinear compares CPU time at two sizes, not wall time,
// through scanTokens, the entry the text rules call.
//
//nolint:paralleltest // CPU-time measurement is per process
func TestTokenScannerWorkIsLinear(t *testing.T) {
	const small, big = 1 << 20, 4 << 20
	shapes := map[string]string{
		"github prefixes": "ghp_" + strings.Repeat("a", 35) + " ",
		"jwt starts":      "eyJabcdefg.eyJabcdefg",
		"pem begins":      "-----BEGIN PRIVATE KEY----- ",
		"pem ends":        "-----END PRIVATE KEY----- ",
		"bearer words":    "bearer: ",
		"dashes":          "-",
		"jwt dashes":      "eyJ-",
	}
	for name, unit := range shapes {
		inputs := map[int]string{small: fillTo(unit, small), big: fillTo(unit, big)}
		requireLinearWork(t, scalingCheck{
			name: name, small: small, big: big, measure: cpuTimer(t),
		}, func(size int) { _ = scanTokens(inputs[size]) })
	}
}
