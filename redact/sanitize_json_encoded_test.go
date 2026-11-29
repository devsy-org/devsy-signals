package redact

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func escapingMasks() map[string]string {
	return map[string]string{
		"angle":      strings.Repeat("<", 1000),
		"ampersand":  strings.Repeat("&", 1000),
		"control":    strings.Repeat("\x01", 1000),
		"quote":      strings.Repeat(`"`, 1000),
		"line sep":   strings.Repeat("\u2028", 400),
		"invalid":    strings.Repeat("\xff", 1000),
		"two byte":   strings.Repeat("\u00e9", 1000),
		"four byte":  strings.Repeat("\U0001F600", 500),
		"ascii":      strings.Repeat("M", 1000),
		"short html": "<<<<<<<<",
	}
}

func TestJSONStringLenIsTheLengthMarshalWrites(t *testing.T) {
	t.Parallel()
	cases := []string{
		"",
		"ascii text",
		escapingMask,
		"\"\\",
		"\b\f\n\r\t",
		"\x00\x01\x1f\x7f",
		"\u2028\u2029",
		"\xff\xfe",
		"\u00e9",
		"\U0001F600",
		"a\xc3",
		"\xed\xa0\x80",
		"x\u2028y<z>&\"q\\",
		string(rune(utf8.MaxRune)),
	}
	for name, mask := range escapingMasks() {
		cases = append(cases, name+mask)
	}
	for _, text := range cases {
		encoded, _ := json.Marshal(text)
		got := jsonStringLen(text)
		// Go 1.23 writes an invalid byte as the six bytes of \ufffd, newer
		// Go as the three bytes of U+FFFD: the count is the larger.
		if got != len(encoded) && (utf8.ValidString(text) || got < len(encoded)) {
			t.Fatalf("%q: jsonStringLen %d, Marshal wrote %d", text, got, len(encoded))
		}
	}
}
