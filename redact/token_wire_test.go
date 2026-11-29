package redact

import (
	"strings"
	"testing"
)

// tokenFamilies are built at run time so the source holds no token literal.
func tokenFamilies() map[string]string {
	return map[string]string{
		"github": "ghp_" + strings.Repeat("a1", 18),
		"pat":    "github_pat_" + strings.Repeat("Z9", 12),
		"jwt": "eyJ" + strings.Repeat(
			"h",
			6,
		) + ".eyJ" + strings.Repeat(
			"p",
			6,
		) + "." + strings.Repeat(
			"s",
			6,
		),
		"aws": "AKIA" + strings.Repeat("Q", 16),
		"pem": "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("M", 20) +
			"\n-----END PRIVATE KEY-----",
	}
}

func TestTokenShapeKeepsSurroundingText(t *testing.T) {
	t.Parallel()
	got := New(Options{}).Redact("before " + tokenFamilies()["github"] + " after")
	if got != "before "+defaultMask+" after" {
		t.Fatalf("got %q", got)
	}
}
