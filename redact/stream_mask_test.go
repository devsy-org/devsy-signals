package redact

import (
	"strings"
	"testing"
)

func streamAtEverySplit(r *Redactor, input string) []string {
	outputs := make([]string, 0, len(input)+1)
	for cut := range len(input) + 1 {
		stream := NewStream(r)
		outputs = append(
			outputs,
			stream.RedactChunk(input[:cut])+stream.RedactChunk(input[cut:])+stream.Flush(),
		)
	}
	return outputs
}

func TestStreamKeepsLaterTextWhenTheMaskLooksLikeJSONSyntax(t *testing.T) {
	t.Parallel()
	input := "\"password\": " + oracleCanary + "\npublic tail\n"
	want := streamAtEverySplit(New(Options{}), input)[0]
	for _, mask := range []string{"[", "]", "{", "}", "[[", "[}", "][", "[x", "x]"} {
		for cut, got := range streamAtEverySplit(New(Options{Mask: mask}), input) {
			if strings.Contains(got, oracleCanary) || got != want {
				t.Fatalf("mask %q cut %d: %q, want %q", mask, cut, got, want)
			}
		}
	}
}

func TestStreamKeepsAMaskTheMemberStageCanRead(t *testing.T) {
	t.Parallel()
	input := "\"password\": " + oracleCanary + "\npublic tail\n"
	for _, mask := range []string{defaultMask, "HIDDEN", "[REDACTED]", "{x}", "[a][b]", "a b", "x:y,z"} {
		got := streamAtEverySplit(New(Options{Mask: mask}), input)[len(input)/2]
		if strings.Contains(got, oracleCanary) || !strings.Contains(got, mask) ||
			!strings.HasSuffix(got, "public tail\n") {
			t.Fatalf("mask %q gave %q", mask, got)
		}
	}
}
