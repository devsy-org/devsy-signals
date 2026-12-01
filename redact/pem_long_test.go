package redact

import (
	"strings"
	"testing"
)

func chunksOf(input string, size int) []string {
	var chunks []string
	for start := 0; start < len(input); start += size {
		chunks = append(chunks, input[start:min(start+size, len(input))])
	}
	return chunks
}

func TestPEMLabelGrammar(t *testing.T) {
	t.Parallel()
	word := strings.Repeat("W", 5000)
	tests := map[string]bool{
		"PRIVATE KEY":                            true,
		"A B C D E F G H I PRIVATE KEY":          true,
		word + " " + word + " PRIVATE KEY":       true,
		"PGP PRIVATE KEY BLOCK":                  true,
		"rsa private key":                        true,
		"RSA \t  PRIVATE\t\tKEY ":                true,
		"ML-DSA-44 PRIVATE KEY":                  true,
		"F\u00d6O PRIVATE KEY":                   true,
		"UNKNOWN THING PRIVATE KEY":              true,
		labelPublic:                              false,
		labelCert:                                false,
		labelPGPPub:                              false,
		labelPGPSig:                              false,
		labelPGPMsg:                              false,
		"PRIVATE KEY INFO":                       true,
		"X PRIVATE KEY Y":                        true,
		"PRIVATE KEYS":                           false,
		"MYPRIVATE KEY":                          false,
		"PRIVATE":                                false,
		"PRIVATE\u00a0KEY":                       false,
		strings.Repeat("W", pemLabelMax-1) + "K": false,
		// A label past the bound cannot be read, so it opens a block.
		strings.Repeat("W", pemLabelMax) + "K": true,
	}
	for label, want := range tests {
		for _, dashes := range []string{pemDashes4, pemDashes} {
			line := dashes + "BEGIN " + label + dashes
			if _, got := pemOpenIn(line); got != want {
				t.Errorf(
					"%d dashes, label %.40q: open = %v, want %v",
					len(dashes),
					label,
					got,
					want,
				)
			}
		}
	}
}
