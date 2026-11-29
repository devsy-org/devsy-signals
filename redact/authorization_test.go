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
