package redact

import (
	"context"
	"log/slog"
)

const (
	maxAttrNodes  = 1 << 14
	maxGroupDepth = maxValueDepth
	exhaustedKey  = "redacted"
)

type attrWalk struct {
	redactor *Redactor
	wire     *slogWire
	left     int
	marked   bool
}

func newAttrWalk(ctx context.Context, r *Redactor, mode slogFormat, left int) *attrWalk {
	return &attrWalk{redactor: r, wire: newSlogWire(ctx, mode), left: left}
}

func (w *attrWalk) exhausted() slogMember {
	w.marked = true
	key, keyOK := w.redactAttrName(exhaustedKey, true)
	value, valueOK := w.maskValue(nil)
	if !keyOK || !valueOK {
		return slogMember{}
	}
	return slogMember{name: key, value: value, generated: true, present: true}
}

func (w *attrWalk) visit() bool {
	w.left--
	return w.left >= 0
}

func (w *attrWalk) redactAttrName(name string, whole bool) (string, bool) {
	result := w.redactor.valueMask()
	if !whole || len(name) > maxValueBytes || !w.redactor.ContainsValue(name) {
		safe, ok := slogName(w.redactor.guardComposite(w.slogText(name)))
		if ok && w.safeName(safe) {
			return safe, true
		}
	}
	for _, mask := range [...]string{result, defaultMask} {
		if w.safeName(mask) {
			return mask, true
		}
	}
	return "", false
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

func (w *attrWalk) redactAttrValue(value slog.Value) (slog.Value, bool) {
	switch value.Kind() {
	case slog.KindString:
		return w.guardValue(w.slogText(value.String()))
	case slog.KindAny:
		return w.guardValue(w.redactSlogAny(value.Any()))
	default:
		if w.matchesPlainValue(value) || !w.safeWire(value) {
			return w.maskValue(nil)
		}
		return value, true
	}
}

func (w *attrWalk) matchesPlainValue(value slog.Value) bool {
	if w.redactor == nil || w.redactor.matcher == nil {
		return false
	}
	if value.Kind() == slog.KindTime {
		zone, _ := value.Time().Zone()
		if len(zone) > maxValueBytes {
			return true
		}
	}
	return w.redactor.ContainsValue(value.String())
}

func (w *attrWalk) redactSlogAny(value any) any {
	if w.wire.mode == slogCustom {
		return w.redactor.redactValue(value)
	}
	result := w.redactor.walkValue(value, slogRenderScratch)
	if safe, ok := safeSlogValue(result); ok && len(w.wire.encode(safe)) > maxValueBytes {
		return w.redactor.valueMarker(maxValueBytes)
	}
	return result
}

func safeSlogValue(value any) (slog.Value, bool) {
	if _, omitted := value.(valueOmitted); omitted {
		return slog.Value{}, false
	}
	return slog.AnyValue(value), true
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
