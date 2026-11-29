package redact

import (
	"encoding/json"
	"testing"
)

func mustMarshalString(t *testing.T, s string) string {
	t.Helper()
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
