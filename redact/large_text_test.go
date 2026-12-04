package redact

import (
	"strings"
	"testing"
)

func TestRedactLargeBoundaryKeepsOneShotRulesThroughLimit(t *testing.T) {
	t.Parallel()
	const suffix = `{"note":"public"}`
	input := strings.Repeat("x", maxOneShotBytes-len(suffix)) + suffix
	r := New(Options{})
	if got := r.Redact(input[:len(input)-1]); got != input[:len(input)-1] {
		t.Fatal("input below the limit changed")
	}
	if got := r.Redact(input); got != input {
		t.Fatal("input at the limit changed")
	}
	if got := r.Redact(input + "\n"); got != defaultMask {
		t.Fatal("input above the limit was not masked")
	}
}

func TestRedactLargePlainBatchesPreserveLateChanges(t *testing.T) {
	t.Parallel()
	var r *Redactor
	prefix := strings.Repeat("p", maxLargeLine) + "\r\n"
	prefix += strings.Repeat("ordinary line\n", maxOneShotBytes/14)
	const tail = "Bearer samplevalue\r\noutside"
	if got := r.Redact(prefix + tail); got != prefix+"Bearer ***\r\noutside" {
		t.Fatal("large plain input changed outside the masked value")
	}
	if got := r.Redact(prefix); got != prefix {
		t.Fatal("large plain input without credentials changed")
	}
}

func TestRedactLargeUncertainInputFailsClosed(t *testing.T) {
	t.Parallel()
	plain := strings.Repeat("p\n", maxOneShotBytes/2+1)
	dense := strings.Repeat("Bearer x\n", maxOneShotBytes/9+1)
	tests := []struct {
		name  string
		input string
		r     *Redactor
	}{
		{"overlong line", strings.Repeat("p", maxLargeLine+1) + "\n" + plain, nil},
		{"JSON", plain + `{"note":"public"}`, nil},
		{"PEM", plain + pemBeginRSA + "\nexample body\n" + pemEndRSA, nil},
		{"registry", plain, New(Options{Values: []string{largeCanary}})},
		{"folded", plain, &Redactor{foldedHeaders: true}},
		{"long mask", plain, New(Options{Mask: strings.Repeat("m", maxLargeMask+1)})},
		{"output expansion", dense, New(Options{Mask: strings.Repeat("m", maxLargeMask)})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.r.Redact(tc.input); got != tc.r.Mask() {
				t.Fatal("large input was not replaced with one mask")
			}
		})
	}
}
