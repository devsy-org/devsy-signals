//go:build !race

package redact

import (
	"strings"
	"testing"
)

// A block that never ends costs the same for every line, so CPU time follows
// the input size.
//
//nolint:paralleltest // CPU-time measurement is per process
func TestShortRecordsAfterABeginLineRunInLinearTime(t *testing.T) {
	const small, big = 4 << 20, 16 << 20
	chunk := strings.Repeat("x\n", 32768)
	run := func(size int) {
		stream := openStream(New(Options{}))
		_ = stream.RedactChunk(pemBeginLine + "\n")
		for range size / len(chunk) {
			_ = stream.RedactChunk(chunk)
		}
		_ = stream.Flush()
	}
	requireLinearWork(t, scalingCheck{
		name: "one-character lines past the cap", small: small, big: big, measure: cpuTimer(t),
	}, run)
}
