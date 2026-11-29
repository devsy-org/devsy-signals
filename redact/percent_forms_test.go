package redact

import (
	"net/url"
	"strings"
	"testing"
)

const percentFixture = "<{{canary:percent}}>/"

func mixedPercentFixture() string {
	return strings.Replace(url.PathEscape(percentFixture), "%3C", "%3c", 1)
}

func TestPercentEscapesKeepOtherBytesCaseSensitive(t *testing.T) {
	t.Parallel()
	r := New(Options{Values: []string{percentFixture, "%A"}})
	if r.ContainsValue(strings.Replace(mixedPercentFixture(), "canary", "CANARY", 1)) {
		t.Error("folded a character outside a percent escape")
	}
	if !r.ContainsValue("%AB") || r.ContainsValue("%a-") {
		t.Error("changed exact matching of an incomplete escape")
	}
}

func TestPercentEscapeFoldingStopsAtEscapes(t *testing.T) {
	t.Parallel()
	r := New(Options{Values: []string{"{{canary:fold}}"}})
	for _, form := range []string{"%7b%7bCANARY%3afold%7d%7d", "%7b%7bcanary%3aFOLD%7d%7d", "%7b%7bcanary%3Afold%7d%7"} {
		if r.ContainsValue(form) {
			t.Errorf("matched %q", form)
		}
	}
	if !r.ContainsValue("x%7b%7bcanary%3Afold%7D%7dx") {
		t.Error("missed the folded form inside text")
	}
}
