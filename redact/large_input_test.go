package redact

import (
	"strings"
	"testing"
)

const (
	largeCanary = "cnry-large-q7Zk4mP2xW9v"
	largeLine   = "ordinary log line without credentials\n"
)

func largeFill(size int) string {
	return strings.Repeat(largeLine, size/len(largeLine)+1)[:size]
}

// largeWith plants text in a large input at each offset.
func largeWith(size int, offsets []int, text string) string {
	fill := largeFill(size)
	var out strings.Builder
	last := 0
	for _, offset := range offsets {
		out.WriteString(fill[last:offset])
		out.WriteString(text)
		last = offset
	}
	out.WriteString(fill[last:])
	return out.String()
}

// Offsets sit on and around the 64 KiB chunk edges the stream path reads.
func largeOffsets(size int) []int {
	return []int{
		0, 1, streamLineLimit - len(largeCanary)/2, streamLineLimit, streamLineLimit + 1,
		7*streamLineLimit - 3, size / 2, size - len(largeCanary),
	}
}

func TestLargeRegisteredValueAcrossChunkEdge(t *testing.T) {
	t.Parallel()
	r := New(Options{Values: []string{largeCanary}})
	size := 2 << 20
	for _, offset := range largeOffsets(size) {
		input := largeWith(size, []int{offset}, " value "+largeCanary+" ")
		if got := r.Redact(input); strings.Contains(got, largeCanary) {
			t.Fatalf("registered value at offset %d survived", offset)
		}
	}
}
