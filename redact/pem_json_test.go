package redact

import (
	"testing"
)

func TestRedactPEMBlockKeepsDocumentsOutsideTheBlock(t *testing.T) {
	t.Parallel()
	input := "{\"a\":1}\n" + pemBeginRSA + "\n[\"fake-one\"]\n" + pemEndRSA + "\n{\"password\":\"fake-two\"}\n"
	got := (*Redactor)(nil).Redact(input)
	if got != "{\"a\":1}\n***\n{\"password\":\"***\"}\n" {
		t.Fatalf("got %q", got)
	}
}
