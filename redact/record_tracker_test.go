package redact

import (
	"strings"
	"testing"
)

const prefixedRecordInput = "INFO [worker] start {\n  \"Cookie\":\"{{canary:prefix}}\",\n" +
	"  \"note\":\"public context\"\n}\npublic tail\n"

func TestStreamRecognizesPrefixedRecord(t *testing.T) {
	t.Parallel()
	got := streamOutput(openStream(New(Options{})), []string{prefixedRecordInput})
	if strings.Contains(got, "{{canary:prefix}}") ||
		!strings.Contains(got, "INFO [worker] start") || !strings.Contains(got, "public context") {
		t.Errorf("prefixed record leaked or lost context: %s", clip(got))
	}
}
