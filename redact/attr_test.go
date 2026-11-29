package redact

import (
	"testing"
)

func slogCanary(t *testing.T, placeholder string) string {
	t.Helper()
	value, err := expandPlaceholders(placeholder)
	if err != nil {
		t.Fatal(err)
	}
	return value
}
