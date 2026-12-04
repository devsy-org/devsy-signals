package redact

import "log/slog"

func (w *attrWalk) groupScope(scope slogScope) slogScope {
	scope.check = w.checkSlogGroups()
	return scope
}

func (w *attrWalk) checkSlogGroups() bool {
	return w.wire.mode == slogJSON && w.redactor != nil && w.redactor.matcher != nil
}

func (w *attrWalk) jsonSlogMemberSize(attr slog.Attr, groupBytes int) int {
	size := groupBytes
	if attr.Value.Kind() != slog.KindGroup {
		size = len(w.wire.encode(attr.Value))
	} else if attr.Key == "" {
		return size - 2
	}
	return size + 1 + len(w.wire.encode(slog.StringValue(attr.Key)))
}

func (w *attrWalk) finishSlogGroup(
	name string,
	out slogOutput,
	scope slogScope,
) (slog.Attr, int, bool) {
	if len(out.attrs) == 0 {
		return slog.Attr{}, 0, false
	}
	attr := newNamedSlogAttr(name, slog.GroupValue(out.attrs...))
	if !w.checkSlogGroups() {
		return attr, 0, true
	}
	if out.bytes > sanitizeJSONRendered {
		return w.replaceSlogGroup(name, scope, valueOverflow(""))
	}
	if w.unsafeSlogMember(attr) {
		return w.replaceSlogGroup(name, scope, nil)
	}
	return attr, out.bytes, true
}

func (w *attrWalk) unsafeSlogMember(attr slog.Attr) bool {
	part := w.wire.encode(slog.GroupValue(attr))
	return part == "" || w.redactor.matchesRawJSON(part)
}

func (w *attrWalk) replaceSlogGroup(
	name string,
	scope slogScope,
	cause any,
) (slog.Attr, int, bool) {
	value, ok := w.maskValue(cause)
	if !ok {
		return slog.Attr{}, 0, false
	}
	if name == "" {
		marker := w.exhaustedName()
		if !marker.present {
			return slog.Attr{}, 0, false
		}
		if name, ok = scope.claim(marker); !ok || !w.safeName(name) {
			return slog.Attr{}, 0, false
		}
	}
	attr := newNamedSlogAttr(name, value)
	return attr, 0, !w.unsafeSlogMember(attr)
}
