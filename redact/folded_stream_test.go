package redact

import (
	"testing"
)

func TestOrdinaryStreamDoesNotJoinAuthorizationRecords(t *testing.T) {
	t.Parallel()
	const input = "Authorization:\n Digest fixture\n"
	stream := openStream(New(Options{}))
	if got := stream.RedactChunk(input) + stream.Flush(); got != input {
		t.Fatalf("ordinary stream changed behavior: %q", got)
	}
}
