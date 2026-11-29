package redact

import (
	"fmt"
	"strings"
	"testing"
)

func nestedHitDoc(t *testing.T, hits, depth int) string {
	t.Helper()
	doc := mustMarshalString(t, strings.Repeat("password=zz ", hits))
	doc = `{"a":` + doc + `}`
	for range depth {
		doc = `{"k":` + mustMarshalString(t, doc) + `}`
	}
	return doc
}

// Documents that fit are not withheld, at every depth.
func TestNestedEscapedMasksThatFitPass(t *testing.T) {
	t.Parallel()
	r := New(Options{Mask: strings.Repeat(`"`, 100)})
	for depth := 0; depth <= 3; depth++ {
		doc := nestedHitDoc(t, 5, depth)
		got := r.SanitizeJSON([]byte(doc))
		if got == sanitizeJSONOverRender || strings.Contains(fmt.Sprint(got), "password=zz") {
			t.Errorf("depth %d: %.80q", depth, got)
		}
	}
}
