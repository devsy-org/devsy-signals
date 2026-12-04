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
	"testing"
)

// canaryForms lists every encoding a canary must not appear in.
func canaryForms(canary string) []string {
	quoted := strconv.Quote(canary)
	query, path := url.QueryEscape(canary), url.PathEscape(canary)
	forms := []string{
		canary,
		quoted[1 : len(quoted)-1],
		query,
		path,
		lowerPercent(query),
		lowerPercent(path),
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

func TestCanaryFormsKeepsCaseOutsidePercentEscapes(t *testing.T) {
	t.Parallel()
	forms := canaryForms("A/B?")
	for _, want := range []string{"A%2FB%3F", "A%2fB%3f"} {
		if !slices.Contains(forms, want) {
			t.Errorf("missing case-preserving URL form %q", want)
		}
	}
	if slices.Contains(forms, "a%2fb%3f") {
		t.Error("URL form lowercased characters outside escapes")
	}
}
