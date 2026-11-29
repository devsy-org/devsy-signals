package redact

import (
	"strings"
	"testing"
)

func streamCutOutput(redactor *Redactor, input string, cut int) string {
	stream := NewStream(redactor)
	return stream.RedactChunk(input[:cut]) + stream.RedactChunk(input[cut:]) + stream.Flush()
}

func requireStreamHidesCanary(t *testing.T, label, input string) {
	t.Helper()
	redactor := New(Options{})
	if strings.Contains(redactor.Redact(input), oracleCanary) {
		t.Fatalf("%s: Redact leaked: %q", label, redactor.Redact(input))
	}
	for cut := range len(input) + 1 {
		if got := streamCutOutput(redactor, input, cut); strings.Contains(got, oracleCanary) {
			t.Fatalf("%s: cut %d leaked: %q", label, cut, got)
		}
	}
}

func TestStreamMasksACredentialKeyTooLongForTheMemberMasker(t *testing.T) {
	t.Parallel()
	names := []string{
		strings.Repeat("a", 70) + "password",
		strings.Repeat("a", 70) + `\u0070assword`,
		strings.Repeat(`\u0061`, 70) + "password",
	}
	values := []string{`"` + oracleCanary + `"`, oracleCanary, `{"x":"` + oracleCanary + `"}`}
	for _, name := range names {
		for _, value := range values {
			requireStreamHidesCanary(t, "name "+name[:12], `{"`+name+`":`+value+`}`+"\n")
			requireStreamHidesCanary(t, "line "+name[:12], `"`+name+`": `+value+"\r\n")
		}
	}
}

func TestStreamMasksAJSONObjectEscapedInsideAString(t *testing.T) {
	t.Parallel()
	inputs := []string{
		`{"payload":"{\"password\":\"` + oracleCanary + `\"}"}` + "\n",
		`{"msg":"x {\"auth\":\"` + oracleCanary + `\"} y"}` + "\n",
		`{"a":["{\"token\":\"` + oracleCanary + `\"}"]}` + "\r\n",
		`'{"payload":"{\"cookie\":\"` + oracleCanary + `\"}"}'` + "\n",
	}
	for _, input := range inputs {
		requireStreamHidesCanary(t, input[:20], input)
	}
}
