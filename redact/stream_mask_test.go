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
	unsafe := []string{
		"[", "]", "{", "}", "[[", "[}", "][", "[x", "x]", "[don't show]", " ", "\n", " , ", "a b",
		"x:y,z", `a"b`, `a\b`, "a\x01b", strings.Repeat("x", streamMaskLimit+1),
	}
	for _, mask := range unsafe {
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
	for _, mask := range []string{
		defaultMask, "HIDDEN", testProviderMask, "{x}", "[a][b]", "#hidden#", "a-b_c.d", "\u2588\u2588",
		strings.Repeat("x", streamMaskLimit),
	} {
		got := streamAtEverySplit(New(Options{Mask: mask}), input)[len(input)/2]
		if strings.Contains(got, oracleCanary) || !strings.Contains(got, mask) ||
			!strings.HasSuffix(got, "public tail\n") {
			t.Fatalf("mask %q gave %q", mask, got)
		}
	}
}

func TestStreamOutputFedBackKeepsThePublicText(t *testing.T) {
	t.Parallel()
	input := "\"password\": " + oracleCanary + "\npublic tail\n"
	for _, mask := range []string{
		defaultMask, "[REDACTED]", "[don't show]", " ", " , ", "{x}",
		strings.Repeat("x", streamMaskLimit), strings.Repeat("x", 1<<16),
	} {
		r := New(Options{Mask: mask})
		first := streamAtEverySplit(r, input)[len(input)/2]
		second := streamAtEverySplit(r, first)[len(first)/2]
		if strings.Contains(second, oracleCanary) || !strings.HasSuffix(second, "public tail\n") ||
			second != first {
			t.Fatalf("mask %.20q: first %.80q, second %.80q", mask, first, second)
		}
	}
}
