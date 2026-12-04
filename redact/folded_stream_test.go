package redact

import (
	"strings"
	"testing"
)

func TestDiagnosticStreamFoldedHeaders(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, input, want string }{
		{
			"fold",
			"Authorization:\r\n example\r\n\tother\r\npublic",
			"Authorization:\r\n***\r\n***\r\npublic",
		},
		{"empty line", "Authorization:\n\n public", "Authorization:\n\n public"},
		{
			"empty value",
			"Proxy-Authorization = \rBasic fixture\rpublic",
			"Proxy-Authorization = \r***\rpublic",
		},
		{
			"multiple headers",
			"Authorization: example Authorization:\nBearer fixture",
			"Authorization: ***\n***",
		},
		{
			"public JSON",
			"{\"note\":\"Authorization:\"}\n public",
			"{\"note\":\"Authorization:\"}\n public",
		},
		{"folded JSON", "Authorization:\n {\"note\":\"public\"}\n", "Authorization:\n\"***\"\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			for cut := range len(test.input) + 1 {
				checkDiagnosticChunks(t, []string{test.input[:cut], test.input[cut:]}, test.want)
			}
			checkDiagnosticChunks(t, chunksOf(test.input, 1), test.want)
		})
	}
}

func TestDiagnosticStreamFoldAfterOverlongRecord(t *testing.T) {
	t.Parallel()
	input := strings.Repeat("x", streamLineLimit+1) + "\r\n public\r\noutside"
	const want = "\"***\"\r\n***\r\noutside"
	for _, cut := range []int{0, streamLineLimit, streamLineLimit + 2, len(input)} {
		checkDiagnosticChunks(t, []string{input[:cut], input[cut:]}, want)
	}
}

func TestDiagnosticStreamClearsFoldOnFlush(t *testing.T) {
	t.Parallel()
	stream := diagnosticFixture(t)
	if got := stream.RedactChunk("Cookie:") + stream.Flush(); got != "Cookie:" {
		t.Fatalf("header: %q", got)
	}
	if got := stream.RedactChunk(" public") + stream.Flush(); got != " public" {
		t.Fatalf("fold survived flush: %q", got)
	}
}

func diagnosticFixture(t *testing.T) *chunkStream {
	t.Helper()
	stream, err := newDiagnosticStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

func checkDiagnosticChunks(t *testing.T, chunks []string, want string) {
	t.Helper()
	if got := streamOutput(diagnosticFixture(t), chunks); got != want {
		t.Fatalf("%d chunks: got %q, want %q", len(chunks), clip(got), want)
	}
}

func TestOrdinaryStreamDoesNotJoinAuthorizationRecords(t *testing.T) {
	t.Parallel()
	const input = "Authorization:\n Digest fixture\n"
	stream := openStream(New(Options{}))
	if got := stream.RedactChunk(input) + stream.Flush(); got != input {
		t.Fatalf("ordinary stream changed behavior: %q", got)
	}
}
