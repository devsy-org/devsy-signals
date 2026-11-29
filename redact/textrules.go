package redact

import (
	"slices"
	"strings"
)

// textSpans collects every byte range to mask. Rules see the original text
// and their ranges are merged, so one rule cannot hide another's match.
func (r *Redactor) textSpans(value string) []matchSpan {
	spans := r.registeredSpans(value)
	flags := ruleFlags{}
	if r != nil {
		flags = ruleFlags{folded: r.foldedHeaders}
	}
	spans = append(spans, scanRuleSpans(value, flags)...)
	slices.SortFunc(spans, func(a, b matchSpan) int { return a.start - b.start })
	return spans
}

type ruleFlags struct {
	folded bool
}

func (r *Redactor) registeredSpans(value string) []matchSpan {
	var spans []matchSpan
	for i, length := range r.matchLengths(value, len(value)) {
		if length > 0 {
			spans = append(spans, matchSpan{i, i + length})
		}
	}
	return spans
}

type headerMatch struct{ prefixEnd, end int }

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func allDigits(text string) bool {
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func applySpans(value string, spans []matchSpan, mask string) string {
	if len(spans) == 0 {
		return value
	}
	var result strings.Builder
	covered := 0
	for _, span := range spans {
		if span.start >= covered {
			result.WriteString(value[covered:span.start])
			result.WriteString(mask)
		}
		covered = max(covered, span.end)
	}
	result.WriteString(value[covered:])
	return result.String()
}
