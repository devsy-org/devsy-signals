package redact

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

func (valueOmitted) MarshalJSON() ([]byte, error) {
	return nil, errors.New("no safe value replacement")
}

func (w *valueWalk) takeText(size int) bool {
	w.inputLeft -= size
	return !w.exhausted()
}

func (w *valueWalk) addString(text string) string {
	w.outputLeft -= jsonStringSize(text)
	return text
}

func jsonStringSize(text string) int {
	if len(text) > maxValueBytes {
		return maxValueBytes + 1
	}
	return jsonStringLen(text)
}

func (w *valueWalk) text(text string, depth int) any {
	if depth == 0 {
		if w.preflight {
			return nil
		}
		return w.redactor.redactBounded(text)
	}
	if !w.takeText(len(text)) || w.preflight {
		return nil
	}
	return w.renderText(text)
}

func (w *valueWalk) renderText(text string) any {
	out, ok := w.redactor.renderValueText(text, w.outputLeft)
	if !ok {
		w.outputLeft = -1
		return nil
	}
	return w.addString(out)
}

func (r *Redactor) renderValueText(text string, limit int) (string, bool) {
	out, ok := r.redactValueText(text, limit)
	return out, ok && jsonStringSize(out) <= limit
}

func (r *Redactor) redactValueText(text string, limit int) (string, bool) {
	s := jsonSanitizer{r: r, left: limit}
	if !s.redactsDirectly() && !s.fits(text) {
		return "", false
	}
	out := s.reuse
	if !s.hasReuse {
		out = s.redactChecked(text)
	}
	if valid := strings.ToValidUTF8(out, utf8Replacement); valid != out {
		out = valid
		if r.ContainsValue(out) {
			out = r.valueMask()
		}
	}
	return out, true
}

func (r *Redactor) valueMask() string {
	mask := r.Mask()
	if jsonStringSize(mask) > maxValueBytes {
		return defaultMask
	}
	return strings.ToValidUTF8(mask, utf8Replacement)
}

func (r *Redactor) valueMarker(omitted int) valueOverflow {
	marker := "[truncated " + strconv.Itoa(omitted) + " bytes]"
	if r.ContainsValue(marker) {
		return valueOverflow(r.valueMask())
	}
	return valueOverflow(marker)
}

func (r *Redactor) redactBounded(text string) any {
	if len(text) <= maxValueBytes {
		if out, ok := r.renderValueText(text, maxValueBytes); ok {
			return out
		}
	}
	return r.valueMarker(len(text))
}

func (r *Redactor) guardComposite(value any) any {
	if r == nil || r.matcher == nil || !r.unsafeValue(value) {
		return value
	}
	for _, mask := range []string{r.valueMask(), defaultMask} {
		if r.unsafeValue(mask) {
			continue
		}
		if _, overflow := value.(valueOverflow); overflow {
			return valueOverflow(mask)
		}
		return mask
	}
	return valueOmitted{}
}

func (r *Redactor) unsafeValue(value any) bool {
	if r.matchesRawValue(value) {
		return true
	}
	encoded, err := json.Marshal(value)
	return err != nil || r.ContainsValue(string(encoded)) ||
		r.unsafeUnescapedJSON(value, string(encoded), r.ContainsValue)
}

func (r *Redactor) matchesRawValue(value any) bool {
	switch value := value.(type) {
	case string:
		return r.ContainsValue(value)
	case valueOverflow:
		return r.ContainsValue(string(value))
	case json.RawMessage:
		return r.matchesRawJSON(string(value))
	case []any:
		return slices.ContainsFunc(value, r.matchesRawValue)
	case map[string]any:
		return r.matchesRawObject(value)
	default:
		return false
	}
}

func (r *Redactor) matchesRawObject(value map[string]any) bool {
	for key, child := range value {
		if r.ContainsValue(key) || r.matchesRawValue(child) {
			return true
		}
	}
	return false
}

func (r *Redactor) matchesRawJSON(text string) bool {
	found := r.ContainsValue(text)
	if found {
		return true
	}
	walkJSONTokens(text, func(start, end int) bool {
		found = text[start] == '"' && r.ContainsValue(jsonTokenString(text[start:end]))
		return !found
	})
	return found
}
