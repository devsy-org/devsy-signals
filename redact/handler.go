package redact

import (
	"context"
	"fmt"
	"log/slog"
)

// NewHandler wraps next to redact log messages, attributes and group names.
// A nil Redactor still applies credential rules.
func NewHandler(next slog.Handler, r *Redactor) slog.Handler {
	return &redactingHandler{next: next, r: r, withLeft: maxAttrNodes}
}

type redactingHandler struct {
	next      slog.Handler
	r         *Redactor
	withLeft  int
	groups    int
	sensitive bool
	spent     bool
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	out := slog.NewRecord(record.Time, record.Level, h.r.Redact(record.Message), record.PC)
	walk := newAttrWalk(h.r)
	record.Attrs(func(a slog.Attr) bool {
		attr := walk.shaped(a, h.sensitive, 0)
		if !attr.Equal(slog.Attr{}) {
			out.AddAttrs(attr)
		}
		return !walk.marked
	})
	if err := h.next.Handle(ctx, out); err != nil {
		return fmt.Errorf("handle redacted log record: %w", err)
	}
	return nil
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 || h.spent {
		return h
	}
	child := *h
	walk := &attrWalk{redactor: h.r, left: h.withLeft}
	out := walk.groupAttrs(attrs, h.sensitive, 0)
	child.withLeft, child.spent = max(walk.left, 0), walk.marked
	if len(out) != 0 {
		child.next = h.next.WithAttrs(out)
	}
	return &child
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	if name == "" || h.spent {
		return h
	}
	child := *h
	if h.groups >= maxGroupDepth || h.withLeft <= 0 {
		return child.exhaustGroup()
	}
	child.withLeft--
	child.groups++
	child.sensitive = h.sensitive || credentialKey(name)
	if safe, ok := h.r.redactAttrName(name, false); ok {
		child.next = h.next.WithGroup(safe)
	}
	return &child
}

func (h *redactingHandler) exhaustGroup() slog.Handler {
	h.spent = true
	marker := (&attrWalk{redactor: h.r}).exhausted()
	if !marker.Equal(slog.Attr{}) {
		h.next = h.next.WithAttrs([]slog.Attr{marker})
	}
	return h
}

func (w *attrWalk) shaped(a slog.Attr, sensitive bool, depth int) slog.Attr {
	if !w.visit() {
		return w.exhausted()
	}
	value, ok := w.resolve(a.Value)
	if !ok {
		return w.exhausted()
	}
	a.Value = value
	if a.Equal(slog.Attr{}) {
		return a
	}
	return w.redactShaped(a, sensitive || credentialKey(a.Key), depth)
}

func (w *attrWalk) redactShaped(a slog.Attr, sensitive bool, depth int) slog.Attr {
	name, ok := w.redactor.redactAttrName(a.Key, a.Value.Kind() != slog.KindGroup)
	if !ok {
		return slog.Attr{}
	}
	value, ok := w.shapedValue(a.Value, sensitive, depth)
	if !ok {
		return slog.Attr{}
	}
	a.Key, a.Value = name, value
	return a
}

func (w *attrWalk) shapedValue(value slog.Value, sensitive bool, depth int) (slog.Value, bool) {
	if value.Kind() == slog.KindGroup && depth < maxValueDepth {
		return slog.GroupValue(w.groupAttrs(value.Group(), sensitive, depth+1)...), true
	}
	if sensitive || value.Kind() == slog.KindGroup {
		return w.redactor.slogMask()
	}
	return w.redactor.redactAttrValue(value)
}

func (w *attrWalk) groupAttrs(attrs []slog.Attr, sensitive bool, depth int) []slog.Attr {
	out := make([]slog.Attr, 0, min(len(attrs), max(w.left, 0)+1))
	for _, attr := range attrs {
		safe := w.shaped(attr, sensitive, depth)
		if !safe.Equal(slog.Attr{}) {
			out = append(out, safe)
		}
		if w.marked {
			break
		}
	}
	return out
}
