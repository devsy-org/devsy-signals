package redact

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

const (
	corpusDir        = "../fixtures/redact"
	exhaustiveLimit  = 4 << 10
	seededSplitCount = 64
)

type generateSpec struct {
	Prefix string `json:"prefix"`
	Pad    string `json:"pad"`
	Bytes  int    `json:"bytes"`
	Suffix string `json:"suffix"`
}

type corpusCase struct {
	Name           string            `json:"name"`
	Rule           string            `json:"rule"`
	Mode           string            `json:"mode"`
	Input          string            `json:"input"`
	InputB64       string            `json:"input_b64"`
	Generate       *generateSpec     `json:"generate"`
	Registered     []string          `json:"registered"`
	Env            map[string]string `json:"env"`
	Splits         [][]int           `json:"splits"`
	AllSplits      bool              `json:"all_splits"`
	MustNotContain []string          `json:"must_not_contain"`
	MustContain    []string          `json:"must_contain"`
	Expect         *string           `json:"expect"`
	ValidJSON      bool              `json:"valid_json"`
	Key            string            `json:"key"`
	Groups         []string          `json:"groups"`
	Message        string            `json:"message"`
	Value          json.RawMessage   `json:"value"`
}

func (c *corpusCase) input() (string, error) {
	switch {
	case c.Generate != nil:
		g := c.Generate
		return g.Prefix + strings.Repeat(g.Pad, g.Bytes) + g.Suffix, nil
	case c.InputB64 != "":
		raw, err := base64.StdEncoding.DecodeString(c.InputB64)
		return string(raw), err
	default:
		return c.Input, nil
	}
}

// seededOffsets is a 32-bit linear congruential generator so a port in another
// language picks the same offsets.
func seededOffsets(size, count int) []int {
	modulus := uint(size + 1)
	state := uint32(1)
	offsets := make([]int, 0, count)
	for range count {
		state = state*1664525 + 1013904223
		offsets = append(offsets, int(uint(state)%modulus))
	}
	return offsets
}
