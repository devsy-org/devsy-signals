package redact

import (
	"encoding/json"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type valueObject struct {
	walk     *valueWalk
	values   map[string]any
	reserved map[string]bool
	aliases  map[string]int
}

func (w *valueWalk) slogValue(value slog.Value, depth int) any {
	switch value.Kind() {
	case slog.KindGroup:
		return w.slogAttrs(value.Group(), depth)
	case slog.KindTime:
		return w.text(value.Time().Format(time.RFC3339Nano), depth)
	default:
		return w.walk(reflect.ValueOf(value.Any()), depth+1)
	}
}

func (w *valueWalk) slogAttrs(attrs []slog.Attr, depth int) any {
	if !w.collectionFits(len(attrs)) {
		return nil
	}
	object := w.object()
	for _, attr := range attrs {
		object.add(attr.Key, reflect.ValueOf(attr.Value), depth+1, false)
		if w.exhausted() {
			break
		}
	}
	return object.values
}

func (w *valueWalk) collectionFits(size int) bool {
	if size > w.inputLeft/valueNodeCost {
		w.inputLeft = -1
		return false
	}
	w.outputLeft -= 2
	return !w.exhausted()
}

func (w *valueWalk) mapping(v reflect.Value, depth int) any {
	if v.Type().Key().Kind() != reflect.String {
		return w.placeholder(v)
	}
	if v.IsNil() {
		return w.nullValue()
	}
	if !w.collectionFits(v.Len()) || !w.takeMapValues(v) {
		return nil
	}
	object := w.object()
	if w.preflight {
		object.preflightMap(v, depth)
		return nil
	}
	keys := v.MapKeys()
	slices.SortFunc(
		keys,
		func(a, b reflect.Value) int { return strings.Compare(a.String(), b.String()) },
	)
	for _, key := range keys {
		object.add(key.String(), v.MapIndex(key), depth+1, false)
		if w.exhausted() {
			break
		}
	}
	return object.values
}

func (o valueObject) preflightMap(v reflect.Value, depth int) {
	iter := v.MapRange()
	for iter.Next() && !o.walk.exhausted() {
		o.add(iter.Key().String(), iter.Value(), depth+1, false)
	}
}

func (w *valueWalk) takeMapValues(v reflect.Value) bool {
	count := v.Len()
	size := v.Type().Elem().Size()
	if count > 0 && size > uintptr(w.inputLeft/count) {
		w.inputLeft = -1
		return false
	}
	return count == 0 || w.takeText(count*int(size))
}

func (w *valueWalk) structure(v reflect.Value, depth int) any {
	w.outputLeft -= 2
	object := w.object()
	for i := 0; i < v.NumField() && !w.exhausted(); i++ {
		w.inputLeft -= valueNodeCost
		field := v.Type().Field(i)
		if !w.takeText(len(field.Tag)) {
			break
		}
		child := v.Field(i)
		if name, quote, ok := fieldName(field, child); ok {
			object.add(name, child, depth+1, quote)
		}
	}
	return object.values
}

func fieldName(field reflect.StructField, value reflect.Value) (string, bool, bool) {
	tag := field.Tag.Get("json")
	if !field.IsExported() || tag == "-" {
		return "", false, false
	}
	name, options, _ := strings.Cut(tag, ",")
	options = "," + options + ","
	if strings.Contains(options, ",omitempty,") && emptyField(value) {
		return "", false, false
	}
	if name == "" {
		name = field.Name
	}
	return name, strings.Contains(options, ",string,"), true
}

func emptyField(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return value.Len() == 0
	case reflect.Struct:
		return false
	default:
		return value.IsZero()
	}
}

func (w *valueWalk) object() valueObject {
	result := valueObject{walk: w}
	if !w.preflight {
		result.values = make(map[string]any)
		result.reserved = make(map[string]bool)
		result.aliases = make(map[string]int)
	}
	return result
}

func (o valueObject) add(key string, value reflect.Value, depth int, quote bool) {
	w := o.walk
	if !w.takeText(len(key)) {
		return
	}
	if w.preflight {
		w.walk(value, depth)
		return
	}
	name, ok := o.takeName(key)
	if !ok {
		return
	}
	if credentialKey(key) {
		w.inputLeft -= valueNodeCost
		o.values[name] = w.addString(w.redactor.valueMask())
		return
	}
	before := w.outputLeft
	output := w.walk(value, depth)
	if quote && !w.exhausted() {
		output = w.quoteScalar(output, before)
	}
	o.values[name] = output
}

func (o valueObject) takeName(key string) (string, bool) {
	w := o.walk
	name, ok := w.redactor.renderValueText(key, w.outputLeft)
	if !ok {
		w.outputLeft = -1
		return "", false
	}
	w.outputLeft -= jsonStringSize(name) + 1
	if len(o.values) != 0 {
		w.outputLeft--
	}
	if w.exhausted() {
		return "", false
	}
	if !o.reserved[name] {
		o.reserved[name] = true
		return name, true
	}
	return unusedKeyWithin(name, o.reserved, o.aliases, func(size int) bool {
		w.outputLeft -= size
		return !w.exhausted()
	})
}

func (w *valueWalk) quoteScalar(value any, before int) any {
	switch value.(type) {
	case string, bool, float32, float64, int64, uint64, json.Number:
		raw, err := json.Marshal(value)
		if err == nil {
			w.outputLeft = before
			return w.renderText(string(raw))
		}
	}
	return value
}

func (w *valueWalk) sequence(v reflect.Value, depth int) any {
	if v.Kind() == reflect.Slice && v.IsNil() {
		return w.nullValue()
	}
	if v.Kind() == reflect.Slice && v.Type().Elem() == reflect.TypeFor[byte]() {
		return w.bytes(v.Bytes(), depth)
	}
	return w.arrayValues(v, depth)
}

func (w *valueWalk) arrayValues(v reflect.Value, depth int) any {
	if !w.collectionFits(v.Len()) {
		return nil
	}
	var out []any
	if !w.preflight {
		out = make([]any, 0, v.Len())
	}
	for i := 0; i < v.Len() && !w.exhausted(); i++ {
		if i > 0 {
			w.outputLeft--
		}
		child := w.walk(v.Index(i), depth+1)
		if !w.preflight {
			out = append(out, child)
		}
	}
	return out
}

func (w *valueWalk) nullValue() any {
	if w.preflight {
		return nil
	}
	return w.number(nil, "null")
}

func (w *valueWalk) bytes(data []byte, depth int) any {
	if depth == 0 && len(data) > maxValueBytes {
		if w.preflight {
			return nil
		}
		return w.redactor.valueMarker(len(data))
	}
	if !w.takeText(len(data)) || w.preflight {
		return nil
	}
	return w.redactBytes(data, depth)
}

func (w *valueWalk) redactBytes(data []byte, depth int) any {
	raw := string(data)
	out, ok := w.redactor.redactValueText(raw, 6*w.outputLeft+2)
	if !ok {
		w.outputLeft = -1
		return nil
	}
	if len(out) <= maxValueBytes && utf8.ValidString(raw) && json.Valid(data) {
		return w.renderJSONBytes(out, maxValueDepth-depth)
	}
	return w.addString(out)
}

func (w *valueWalk) renderJSONBytes(out string, limit int) any {
	raw := json.RawMessage(out)
	rendered, err := json.Marshal(raw)
	if err != nil || !jsonValueDepthFits(out, limit) {
		return w.addString(out)
	}
	w.outputLeft -= len(rendered)
	return raw
}

func jsonValueDepthFits(text string, limit int) bool {
	depth := 0
	walkJSONTokens(text, func(start, _ int) bool {
		switch text[start] {
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
		return depth <= limit
	})
	return depth <= limit
}
