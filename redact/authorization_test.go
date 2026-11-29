package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodedOrdinaryKeysKeepTheirValues(t *testing.T) {
	t.Parallel()
	r := New(Options{})
	input := `{"X-Author":"public","\\u0041uthorization":"public"}`
	output := r.Redact(input)
	if !json.Valid([]byte(output)) || strings.Count(output, "public") != 2 {
		t.Fatalf("decoded noncredential keys lost their values: %q", output)
	}
}

func TestLiteralRegistrationProtectsNestedJSONStrings(t *testing.T) {
	t.Parallel()
	const fragment = `{ "credential" : "private-json-string" }`
	r := New(Options{Values: []string{fragment}})
	input, err := json.Marshal(map[string]string{"nested": fragment, "note": "public"})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Redact(string(input))
	if got != `{"nested":"***","note":"public"}` {
		t.Fatalf("JSON-encoded registered string was not masked: %s", got)
	}
}
