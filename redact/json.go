package redact

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func (r *Redactor) redactJSON(text string) (string, bool) {
	_, encoded, valid := r.sanitizeDocument(text, true)
	return encoded, valid
}

// Limits on the rendered output of one document.
const (
	// sanitizeJSONRendered caps the rendered output of one call: the bytes
	// json.Marshal writes, masks and escapes included.
	sanitizeJSONRendered = 4 << 20
	// sanitizeJSONMaskMax is the longest mask the budget accepts. A call that
	// would write a longer one returns the output marker, so the cost of one
	// call does not grow with the length of an operator's mask.
	sanitizeJSONMaskMax = 64 << 10

	// sanitizeJSONOverRender replaces a document whose rendered output, with
	// the mask expanded, would pass sanitizeJSONRendered.
	sanitizeJSONOverRender = "[value withheld: output over 4 MiB sanitize limit]"
	// sanitizeJSONOverRenderJSON is the same marker as the text entry points
	// and the streams write it, so a withheld document leaves a visible value.
	sanitizeJSONOverRenderJSON = `"` + sanitizeJSONOverRender + `"`
)

// fallbackDocument is what a whole-document fallback returns, through one
// mask-budget check for every path that gives up on the document.
func (r *Redactor) fallbackDocument(encode bool) (any, string, bool) {
	if len(r.Mask()) > sanitizeJSONMaskMax {
		return sanitizeJSONOverRender, sanitizeJSONOverRenderJSON, true
	}
	return r.Mask(), r.maskJSON(encode), true
}

// sanitizeDocument returns the sanitized value, its JSON text when encode is
// set, and whether text was JSON. A fixed value, such as the mask, is encoded
// only when the caller wants the text, so SanitizeJSON never copies a long
// mask into JSON it does not return.
func (r *Redactor) sanitizeDocument(text string, encode bool) (any, string, bool) {
	if !validJSONLine([]byte(text)) {
		return nil, "", false
	}
	s := &jsonSanitizer{r: r, left: sanitizeJSONRendered}
	value, ok := r.decodeSafe(text)
	if !ok {
		return r.fallbackDocument(encode)
	}
	value = s.value(value)
	if s.over() {
		return sanitizeJSONOverRender, sanitizeJSONOverRenderJSON, true
	}
	result, err := json.Marshal(value)
	if err != nil || r.ContainsValue(string(result)) {
		return r.fallbackDocument(encode)
	}
	return value, string(result), true
}

func (r *Redactor) maskJSON(encode bool) string {
	if !encode {
		return ""
	}
	return r.jsonMask()
}

func (r *Redactor) jsonMask() string {
	encoded, _ := json.Marshal(r.Mask())
	return string(encoded)
}

// decodeSafe decodes text and reports false when a registered value would
// cross its tokens or hide in an escape.
func (r *Redactor) decodeSafe(text string) (any, bool) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil {
		return nil, false
	}
	return value, true
}

// jsonSanitizer holds what is left of the output budget of one SanitizeJSON
// call. Every mask, string and number it produces is charged, so a long mask
// cannot grow the rendered document past sanitizeJSONRendered.
type jsonSanitizer struct {
	r    *Redactor
	left int
	// maskLen is the encoded length of the mask, or 0 before it is known.
	maskLen int
}

// maskCost is the bytes one mask takes in the output, quotes included. It is
// measured without encoding the mask.
func (s *jsonSanitizer) maskCost() int {
	if s.maskLen == 0 {
		s.maskLen = sanitizeJSONRendered + 1
		if mask := s.r.Mask(); len(mask) <= sanitizeJSONMaskMax {
			s.maskLen = jsonStringLen(mask)
		}
	}
	return s.maskLen
}

// charge takes n bytes of the budget and reports whether any is left.
func (s *jsonSanitizer) charge(n int) bool {
	s.left -= n
	return !s.over()
}

// jsonStringLen is the length of s as json.Marshal writes it, quotes included:
// the characters < > & U+2028 U+2029 and control bytes take six bytes, an
// invalid byte takes six for \ufffd, a quote, a backslash and the short
// escapes take two.
func jsonStringLen(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			n += asciiJSONLen(c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, r == '\u2028', r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

func asciiJSONLen(c byte) int {
	switch c {
	case '"', '\\', '\b', '\f', '\n', '\r', '\t':
		return 2
	case '<', '>', '&':
		return 6
	}
	if c < 0x20 {
		return 6
	}
	return 1
}

func (s *jsonSanitizer) over() bool { return s.left < 0 }

func (s *jsonSanitizer) mask() string {
	s.left -= s.maskCost()
	return s.r.Mask()
}

func (s *jsonSanitizer) value(value any) any {
	if s.over() {
		return nil
	}
	switch value := value.(type) {
	case string:
		return s.str(value)
	case json.Number, bool, nil:
		return s.scalar(value)
	case []any:
		return s.array(value)
	case map[string]any:
		return s.object(value)
	default:
		return s.mask()
	}
}

func (s *jsonSanitizer) scalar(value any) any {
	rendered := "null"
	switch value := value.(type) {
	case json.Number:
		rendered = value.String()
	case bool:
		rendered = strconv.FormatBool(value)
	}
	if s.r.ContainsValue(rendered) {
		return s.mask()
	}
	s.left -= len(rendered)
	return value
}

func (r *Redactor) sanitizeString(value string) string {
	if r.matchesString(value) {
		return r.Mask()
	}
	return r.Redact(value)
}

func (r *Redactor) matchesString(value string) bool {
	if r == nil || r.matcher == nil {
		return false
	}
	if r.ContainsValue(value) {
		return true
	}
	if !needsEscaping(value) {
		return false
	}
	if r.ContainsValue(strconv.Quote(value)) {
		return true
	}
	encoded, _ := json.Marshal(value)
	return r.ContainsValue(string(encoded))
}

// needsEscaping reports bytes that Go or JSON quoting rewrites. Without
// them the quoted forms hold the same bytes as the text, already checked.
func needsEscaping(value string) bool {
	if strings.ContainsAny(value, "\"\\<>&") {
		return true
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] >= 0x7f {
			return true
		}
	}
	return false
}

func (s *jsonSanitizer) array(values []any) []any {
	s.left -= 2 + max(0, len(values)-1)
	if s.over() {
		return nil
	}
	result := make([]any, len(values))
	for i, value := range values {
		result[i] = s.value(value)
	}
	return result
}

// objectKeys holds the keys of one object as the output shows them. reserved
// holds every shown key, so an alias never lands on one.
type objectKeys struct {
	sorted   []string
	display  map[string]string
	reserved map[string]bool
	// lastAlias is built at the first alias, so most objects never allocate it.
	lastAlias map[string]int
}

// cleanKeys redacts the keys and stops as soon as the budget is spent.
// The caller makes the slice and the maps, so that small ones stay on its
// stack.
func (s *jsonSanitizer) cleanKeys(
	values map[string]any, sorted []string, display map[string]string, reserved map[string]bool,
) ([]string, bool) {
	for key := range values {
		sorted = append(sorted, key)
		cleaned := s.str(key)
		if s.over() {
			return sorted, false
		}
		display[key] = cleaned
		reserved[cleaned] = true
	}
	slices.Sort(sorted)
	return sorted, true
}

// shownKey is the key the output shows for key: its cleaned form, or an alias
// when another member already shows that form. When the object cannot go on,
// halt is set and result is what the object becomes: nil when the budget is
// spent, the mask when an alias holds a registered value.
func (s *jsonSanitizer) shownKey(
	keys *objectKeys, output map[string]any, key string,
) (shown string, halt bool, result any) {
	cleaned := keys.display[key]
	if _, exists := output[cleaned]; !exists {
		return cleaned, false, nil
	}
	if keys.lastAlias == nil {
		keys.lastAlias = make(map[string]int)
	}
	alias, ok := unusedKeyWithin(cleaned, keys.reserved, keys.lastAlias, s.charge)
	switch {
	case !ok:
		return "", true, nil
	case s.r.matchesString(alias):
		return "", true, s.mask()
	}
	return alias, false, nil
}

func (s *jsonSanitizer) object(values map[string]any) any {
	s.left -= 2 + max(0, len(values)-1) + len(values)
	if s.over() {
		return nil
	}
	display := make(map[string]string, len(values))
	reserved := make(map[string]bool, len(values))
	sorted, ok := s.cleanKeys(values, make([]string, 0, len(values)), display, reserved)
	if !ok {
		return nil
	}
	keys := objectKeys{sorted: sorted, display: display, reserved: reserved}
	output := make(map[string]any, len(values))
	for _, key := range keys.sorted {
		if s.over() {
			return nil
		}
		cleaned, halt, result := s.shownKey(&keys, output, key)
		if halt {
			return result
		}
		if IsCredentialKey(key) {
			output[cleaned] = s.mask()
		} else {
			output[cleaned] = s.value(values[key])
		}
	}
	return output
}
