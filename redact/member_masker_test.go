package redact

import (
	"strings"
	"testing"
)

func expandCanaries(t *testing.T, text string) string {
	t.Helper()
	expanded, err := expandPlaceholders(text)
	if err != nil {
		t.Fatal(err)
	}
	return expanded
}

// streamRuns feeds input whole, byte by byte, at every two-way split and at
// seeded random splits, and fails unless all runs agree.
func streamRuns(t *testing.T, newStream func() *chunkStream, input string) string {
	t.Helper()
	run := func(cuts ...int) string {
		stream := newStream()
		var out strings.Builder
		previous := 0
		for _, cut := range append(cuts, len(input)) {
			out.WriteString(stream.RedactChunk(input[previous:cut]))
			previous = cut
		}
		out.WriteString(stream.Flush())
		return out.String()
	}
	whole := run()
	check := func(label string, got string) {
		if got != whole {
			t.Fatalf("%s: got %q, whole input gave %q", label, got, whole)
		}
	}
	every := make([]int, 0, len(input))
	for cut := 1; cut < len(input); cut++ {
		check("split", run(cut))
		every = append(every, cut)
	}
	check("byte by byte", run(every...))
	state := uint32(7)
	next := func(limit uint32) int {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		return int(state%limit) + 1
	}
	for range 50 {
		var cuts []int
		for position := next(9); position < len(input); position += next(9) {
			cuts = append(cuts, position)
		}
		check("random split", run(cuts...))
	}
	return whole
}

// squash drops white space: the record rules that run first re-encode JSON
// compactly, and only the member stage is under test here.
func squash(text string) string {
	return strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "").Replace(text)
}

const (
	keepN1   = `"n":1`
	keepN2   = `"n": 1`
	keepTail = "public tail"
)

func TestMemberMaskerLeavesOrdinaryTextAlone(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		`{"level":"info","msg":"token refreshed"}` + "\n",
		`{"user":"ann","note":"the password is not here","n":1}` + "\n",
		"plain 'quoted' text with \"quotes\" and a: colon\n",
		"say \"hi\" and \"bye\"; key \"x\" : value\n",
	} {
		got := streamRuns(t, func() *chunkStream { return openStream(New(Options{})) }, input)
		if got != input {
			t.Fatalf("ordinary text changed: %q -> %q", input, got)
		}
	}
}

func TestMemberMaskerKeepsKeyTextAndMasksValueOnly(t *testing.T) {
	t.Parallel()
	got := streamRuns(t, func() *chunkStream { return openStream(New(Options{})) },
		`app-1  | {"user": "ann", "Api-Token" : "x", "n": 1}`+"\n")
	if want := `app-1  | {"user": "ann", "Api-Token" : "***", "n": 1}` + "\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMemberMaskerKeepsAfterPartialCandidate(t *testing.T) {
	t.Parallel()
	got := streamRuns(t, func() *chunkStream { return openStream(New(Options{})) }, "\"password\"")
	if got != "\"password\"" {
		t.Fatalf("pending key candidate changed or lost: %q", got)
	}
}

func TestMemberMaskerUsesTheDefaultMaskInAStream(t *testing.T) {
	t.Parallel()
	r := New(Options{Mask: "a-b"})
	got := streamRuns(t, func() *chunkStream { return openStream(r) },
		"app | {'token': 'x', \"n\": 1}\n")
	if want := "app | {'token': ***, \"n\": 1}\n"; got != want {
		t.Fatalf("the stream did not write the default mask: got %q, want %q", got, want)
	}
}

func TestMemberMaskerHoldsOnlyAKeyCandidate(t *testing.T) {
	t.Parallel()
	stream := openStream(New(Options{}))
	chunk := strings.Repeat("x", 200) + " \"" + strings.Repeat("y", 200)
	_ = stream.RedactChunk(chunk)
	if stream.members.heldLen > memberHeldCap {
		t.Fatalf("held %d bytes", stream.members.heldLen)
	}
}

func FuzzMemberMaskerChunking(f *testing.F) {
	for _, seed := range []string{
		`{"api_token":"x","n":1}`, "{'db_password': 'x'}", "app-1  | {\n  \"password\": \"x\"\n}\n",
		"it's \"quoted {\"secret\":[1,{\"a\":\"b\"}]} end", "\"Authorization\": \"Bearer x\",\r\n",
		`"password":`, `'token' :  "a\"b" ,`,
		pemBeginRSA + "\ncanary-aaaa1111\n" + pemEndRSA + "\n",
	} {
		f.Add(seed, uint8(3))
	}
	f.Fuzz(func(t *testing.T, input string, step uint8) {
		newStream := func() *chunkStream { return openStream(New(Options{Values: []string{"zq9canary"}})) }
		whole := newStream()
		want := whole.RedactChunk(input) + whole.Flush()
		stream := newStream()
		var got strings.Builder
		size := int(step%16) + 1
		for start := 0; start < len(input); start += size {
			got.WriteString(stream.RedactChunk(input[start:min(start+size, len(input))]))
		}
		got.WriteString(stream.Flush())
		if got.String() != want {
			t.Fatalf("chunked %q, whole %q", got.String(), want)
		}
	})
}

func TestMemberMaskerSessionAndAuthKeys(t *testing.T) {
	t.Parallel()
	keep := []string{
		`{"session_id":"s1","sessionId":"s2","session.id":"s3","session":"s4","author":"ann","auth_user":"u"}`,
		`{'session_id': 's1', 'author': 'ann'}`,
	}
	for _, input := range keep {
		got := streamRuns(t, func() *chunkStream { return openStream(New(Options{})) }, input+"\n")
		if squash(got) != squash(input+"\n") {
			t.Fatalf("ordinary key lost its value: %q -> %q", input, got)
		}
	}
	for _, key := range []string{"session_token", "session_secret", "sessionToken", "auth", "AUTH"} {
		input := `app | {"` + key + `":"{{canary:a}}","n":1}`
		got := streamRuns(
			t,
			func() *chunkStream { return openStream(New(Options{})) },
			expandCanaries(t, input)+"\n",
		)
		if strings.Contains(got, "cnry-") || !strings.Contains(squash(got), keepN1) {
			t.Fatalf("%s: %q", key, got)
		}
	}
}
