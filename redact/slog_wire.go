package redact

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

type slogFormat uint8

const (
	slogCustom slogFormat = iota
	slogJSON
	slogText
	slogRenderScratch = 6 * (maxValueBytes + 1)
)

type slogWire struct {
	out    bytes.Buffer
	format func(slog.Record)
	mode   slogFormat
}

func newSlogWire(ctx context.Context, mode slogFormat) *slogWire {
	wire := &slogWire{mode: mode}
	var sink slog.Handler
	switch mode {
	case slogJSON:
		sink = slog.NewJSONHandler(&wire.out, nil)
	case slogText:
		sink = slog.NewTextHandler(&wire.out, nil)
	default:
		return wire
	}
	wire.format = func(record slog.Record) {
		_ = sink.Handle(ctx, record)
	}
	return wire
}

// Format only values already copied to trusted, bounded types.
func (w *slogWire) encode(value slog.Value) string {
	if w.format == nil {
		data, _ := json.Marshal(value.Any())
		return string(data)
	}
	w.out.Reset()
	record := slog.NewRecord(time.Time{}, slog.LevelInfo, "", 0)
	const probeKey = "x"
	record.AddAttrs(slog.Attr{Key: probeKey, Value: value})
	w.format(record)
	raw := w.out.String()
	if w.mode == slogText {
		return slogWireField(raw, `level=INFO msg="" x=`, "\n")
	}
	return slogWireField(raw, `{"level":"INFO","msg":"","x":`, "}\n")
}

func slogWireField(raw, prefix, suffix string) string {
	field, hasPrefix := strings.CutPrefix(raw, prefix)
	field, hasSuffix := strings.CutSuffix(field, suffix)
	if !hasPrefix || !hasSuffix {
		return ""
	}
	return field
}

func (w *attrWalk) safeWire(value slog.Value) bool {
	encoded := w.wire.encode(value)
	return len(encoded) != 0 && len(encoded) <= maxValueBytes && !w.redactor.ContainsValue(encoded)
}

func (w *attrWalk) configuredSlogMask() string {
	if w.wire.mode == slogCustom {
		return w.redactor.valueMask()
	}
	mask := w.redactor.Mask()
	if mask == defaultMask {
		return mask
	}
	if len(mask) <= maxValueBytes {
		mask = strings.ToValidUTF8(mask, utf8Replacement)
		if len(mask) <= maxValueBytes && w.safeWire(slog.StringValue(mask)) {
			return mask
		}
	}
	return defaultMask
}

func (w *attrWalk) slogText(text string) any {
	if w.wire.mode == slogCustom {
		return w.redactor.redactBounded(text)
	}
	if len(text) <= maxValueBytes {
		if out, ok := w.redactor.redactValueText(
			text,
			slogRenderScratch,
		); ok &&
			len(out) <= maxValueBytes {
			if len(w.wire.encode(slog.StringValue(out))) <= maxValueBytes {
				return out
			}
		}
	}
	return w.redactor.valueMarkerWith(len(text), w.configuredSlogMask)
}

func (w *attrWalk) guardValue(value any) (slog.Value, bool) {
	if safe, ok := w.checkedSlogValue(value); ok {
		return safe, true
	}
	return w.maskValue(value)
}

func (w *attrWalk) checkedSlogValue(value any) (slog.Value, bool) {
	safe, ok := safeSlogValue(value)
	if !ok || (w.redactor != nil && w.redactor.matcher != nil && w.redactor.unsafeValue(value)) {
		return slog.Value{}, false
	}
	return safe, w.safeWire(safe)
}

func (w *attrWalk) maskValue(value any) (slog.Value, bool) {
	for _, mask := range [...]string{w.configuredSlogMask(), defaultMask} {
		var candidate any = mask
		if _, overflow := value.(valueOverflow); overflow {
			candidate = valueOverflow(mask)
		}
		if safe, ok := w.checkedSlogValue(candidate); ok {
			return safe, true
		}
	}
	return slog.Value{}, false
}

func (w *attrWalk) message(text string) (string, bool) {
	result := w.slogText(text)
	for _, choice := range [...]any{result, w.configuredSlogMask(), defaultMask, ""} {
		msg, ok := slogName(choice)
		if ok && !w.redactor.ContainsValue(msg) && w.safeWire(slog.StringValue(msg)) {
			return msg, true
		}
	}
	return "", false
}

func (w *attrWalk) safeName(name string) bool {
	return len(name) <= maxValueBytes && !w.redactor.ContainsValue(name) &&
		w.safeWire(slog.StringValue(name))
}

func (w *attrWalk) appendPath(path, name string) (string, bool) {
	if w.wire.mode != slogText {
		return path, true
	}
	full, ok := textSlogPath(path, name)
	if !ok {
		return "", false
	}
	if path != "" && name == "" {
		quoted := strconv.Quote(full)
		return full, len(quoted) <= maxValueBytes &&
			!w.redactor.ContainsValue(full) && !w.redactor.ContainsValue(quoted)
	}
	return full, w.safeName(full)
}

func textSlogPath(path, name string) (string, bool) {
	if path == "" {
		return name, true
	}
	if len(path)+1+len(name) > maxValueBytes {
		return "", false
	}
	return path + "." + name, true
}
