package redact

import (
	"strings"
	"testing"
)

// The probe must not be a byte of the value: 5,000 of one byte and 1,000
// copies of the six probe bytes of the first version hold no secret.
func TestLongMaskDoesNotChargeValueBytesAsMasks(t *testing.T) {
	t.Parallel()
	r := New(Options{Mask: strings.Repeat("M", 1000)})
	for _, value := range []string{
		strings.Repeat("~", 5000), strings.Repeat("~^|#@%", 1000), strings.Repeat("!", 5000),
	} {
		if got := r.SanitizeJSON([]byte(`"` + value + `"`)); got != value {
			t.Fatalf("%.12s: got %.60v", value, got)
		}
	}
}
