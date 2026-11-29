package redact

import (
	"testing"
)

func TestAuthSegmentIsForEnvironmentNamesOnly(t *testing.T) {
	t.Parallel()
	r := New(Options{})
	for _, input := range []string{"github_auth=abcd1234 tail", "auth_user: abcd1234 tail"} {
		if got := r.Redact(input); got != input {
			t.Errorf("Redact(%q) = %q, free text must keep exact auth only", input, got)
		}
	}
}
