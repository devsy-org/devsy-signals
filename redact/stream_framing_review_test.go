package redact

import (
	"strings"
	"testing"
)

func TestStreamPreservesHeldLineAtLimitBeforeCRLF(t *testing.T) {
	t.Parallel()
	line := strings.Repeat(" ", streamLineLimit-1) + "["
	input := line + "\r\nx\r\n"
	for _, cut := range []int{0, len(line), len(line) + 1, len(line) + 2, len(input)} {
		if got := streamCutOutput(nil, input, cut); got != input {
			t.Fatalf("split %d changed the held line at the limit: %s", cut, clip(got))
		}
	}
}

func TestStreamRetriesAfterFormedRecordRejectsOpener(t *testing.T) {
	t.Parallel()
	r := New(Options{})
	for _, ending := range lineEndings {
		prefix := "{" + ending + `"note":"public",` + ending
		open := "{" + ending
		end := `"note":"old",` + ending + `"note":"public"}` + ending
		want := prefix + r.Redact(strings.TrimSuffix(open+end, ending)) + ending
		stream := openStream(r)
		if got := stream.RedactChunk(prefix); got != "" {
			t.Fatalf("first candidate emitted early: %q", got)
		}
		if got := stream.RedactChunk(open); got != prefix {
			t.Fatalf("second candidate not held: %q", got)
		}
		if got := stream.RedactChunk(end) + stream.Flush(); prefix+got != want {
			t.Fatalf("second record lost: %q", got)
		}
		assertAllStreamCuts(t, r, prefix+open+end, want)
	}
}

func TestStreamDistinguishesNormalizationFromMasking(t *testing.T) {
	t.Parallel()
	r := New(Options{})
	for _, ending := range lineEndings {
		input := "[" + ending + `  {"note":"old","note":"public"},` + ending + "  0" + ending + "]" + ending
		want := r.Redact(strings.TrimSuffix(input, ending)) + ending
		if !strings.Contains(want, "public") || !strings.Contains(want, "0") {
			t.Fatalf("one-shot lost public content: %q", want)
		}
		assertAllStreamCuts(t, r, input, want)
	}
}

func TestStreamMasksColonBreakInCommittedArray(t *testing.T) {
	t.Parallel()
	for _, ending := range lineEndings {
		input := `{"note":[` + ending + `123 : sample-value` + ending + keepTail + ending
		assertAllStreamCuts(t, nil, input, `"***"`+ending+keepTail+ending)
	}
}
