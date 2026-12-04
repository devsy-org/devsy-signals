package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// canaryForms lists every encoding a canary must not appear in.
func canaryForms(canary string) []string {
	quoted := strconv.Quote(canary)
	forms := []string{
		canary,
		quoted[1 : len(quoted)-1],
		url.QueryEscape(canary),
		url.PathEscape(canary),
		base64.StdEncoding.EncodeToString([]byte(canary)),
		base64.RawStdEncoding.EncodeToString([]byte(canary)),
		base64.URLEncoding.EncodeToString([]byte(canary)),
		base64.RawURLEncoding.EncodeToString([]byte(canary)),
	}
	for _, escapeHTML := range []bool{true, false} {
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(escapeHTML)
		if encoder.Encode(canary) == nil {
			encoded := strings.TrimSuffix(buffer.String(), "\n")
			forms = append(forms, encoded[1:len(encoded)-1])
		}
	}
	sort.Strings(forms)
	return slices.Compact(forms)
}
