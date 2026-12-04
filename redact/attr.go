package redact

import "log/slog"

const (
	maxAttrNodes  = 1 << 14
	maxGroupDepth = maxValueDepth
	exhaustedKey  = "redacted"
)

type attrWalk struct {
	redactor *Redactor
	left     int
	marked   bool
}

func newAttrWalk(r *Redactor) *attrWalk {
	return &attrWalk{redactor: r, left: maxAttrNodes}
}

func (w *attrWalk) exhausted() slog.Attr {
	w.marked = true
	key, keyOK := w.redactor.redactAttrName(exhaustedKey, true)
	value, valueOK := w.redactor.slogMask()
	if !keyOK || !valueOK {
		return slog.Attr{}
	}
	marker := slog.Attr{Value: value}
	marker.Key = key
	return marker
}

func (w *attrWalk) visit() bool {
	w.left--
	return w.left >= 0
}

func (r *Redactor) redactAttrName(name string, whole bool) (string, bool) {
	if whole && len(name) <= maxValueBytes && r.ContainsValue(name) {
		return slogName(r.guardComposite(r.valueMask()))
	}
	return slogName(r.guardComposite(r.redactBounded(name)))
}

func slogName(value any) (string, bool) {
	switch value := value.(type) {
	case string:
		return value, true
	case valueOverflow:
		return string(value), true
	default:
		return "", false
	}
}

func (r *Redactor) slogMask() (slog.Value, bool) {
	return safeSlogValue(r.guardComposite(r.valueMask()))
}

func (r *Redactor) redactAttrValue(value slog.Value) (slog.Value, bool) {
	switch value.Kind() {
	case slog.KindString, slog.KindAny:
		return safeSlogValue(r.redactValue(value.Any()))
	default:
		return r.redactPlainKind(value)
	}
}

func safeSlogValue(value any) (slog.Value, bool) {
	if _, omitted := value.(valueOmitted); omitted {
		return slog.Value{}, false
	}
	return slog.AnyValue(value), true
}

func (r *Redactor) redactPlainKind(value slog.Value) (slog.Value, bool) {
	if r != nil && r.matcher != nil &&
		(r.ContainsValue(value.String()) || r.unsafeValue(value.Any())) {
		return r.slogMask()
	}
	return value, true
}

// Charge later LogValue calls separately so a chain cannot bypass the node budget.
func (w *attrWalk) resolve(v slog.Value) (slog.Value, bool) {
	for step := 0; v.Kind() == slog.KindLogValuer; step++ {
		if step > 0 && !w.visit() {
			return v, false
		}
		v = logValueStep(v.LogValuer())
	}
	return v, true
}

func logValueStep(valuer slog.LogValuer) (value slog.Value) {
	defer func() {
		if recover() != nil {
			value = slog.StringValue("LogValue panicked")
		}
	}()
	return valuer.LogValue()
}
