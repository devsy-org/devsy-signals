package redact

import "strings"

const defaultMask = "***"

// Options configures New. Values are registered from one byte.
type Options struct {
	Values []string
	Mask   string
}

type Redactor struct {
	values    []string
	matcher   *byteMatcher
	maxLength int
	mask      string
}

func New(opts Options) *Redactor {
	mask := opts.Mask
	if mask == "" {
		mask = defaultMask
	}
	collector := valueCollector{
		values: make([]string, 0, len(opts.Values)),
		seen:   make(map[string]struct{}),
	}
	collector.explicit(opts.Values)
	return newRedactor(collector.values, mask)
}

type valueCollector struct {
	values []string
	seen   map[string]struct{}
}

func (c *valueCollector) add(value string, minimum int) {
	if len(value) < minimum {
		return
	}
	if _, ok := c.seen[value]; ok {
		return
	}
	c.seen[value] = struct{}{}
	c.values = append(c.values, strings.Clone(value))
}

func (c *valueCollector) explicit(values []string) {
	for _, value := range values {
		c.add(value, 1)
	}
}

func (r *Redactor) Redact(value string) string {
	return r.redactText(value)
}

// IsCredentialKey reports whether key names a credential, so its value is
// masked whole.
func IsCredentialKey(key string) bool {
	return credentialKey(key)
}

func (r *Redactor) ContainsValue(value string) bool {
	if r == nil || r.matcher == nil {
		return false
	}
	scan := r.matcher.start()
	for i := range len(value) {
		scan = r.matcher.advance(scan, value[i])
		if scan.longest() > 0 {
			return true
		}
	}
	return false
}

func newRedactor(values []string, mask string) *Redactor {
	r := &Redactor{values: values, mask: mask}
	if len(values) == 0 {
		return r
	}
	patterns, folded := foldedPatternSet(values)
	r.matcher = newByteMatcher(patterns, folded)
	for _, pattern := range patterns {
		r.maxLength = max(r.maxLength, len(pattern))
	}
	return r
}

func (r *Redactor) Mask() string {
	if r == nil || r.mask == "" {
		return defaultMask
	}
	return r.mask
}

func (r *Redactor) redactText(value string) string {
	value = applySpans(value, r.textSpans(value), r.Mask())
	return value
}
