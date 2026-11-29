package redact

import (
	"testing"
)

func TestMemberNameDecoder(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		`plain-name`:   "plain-name",
		`pa\u0073s`:    "pas" + "s",
		`\ud83d\ude00`: "\U0001F600",
		`a\/b\"c\\d`:   `a/b"c\d`,
		`\u00e9`:       "\u00e9",
		`\ud83dx`:      "\ufffdx",
		`\u12`:         `\u12`,
		`trailing\`:    `trailing\`,
		`\n\t\b\f\r`:   "\n\t\b\f\r",
		`\x41`:         "x41",
	}
	for raw, want := range tests {
		if got := decodeMemberName(raw); got != want {
			t.Errorf("decodeMemberName(%q) = %q, want %q", raw, got, want)
		}
	}
}
