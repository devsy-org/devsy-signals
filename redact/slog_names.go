package redact

import (
	"log/slog"
	"slices"
	"strconv"
	"strings"
)

type slogMember struct {
	name      string
	value     slog.Value
	children  []slogMember
	generated bool
	group     bool
	present   bool
}

type slogNames struct {
	natural  map[string]bool
	reserved map[string]bool
	used     map[string]bool
	suffixes map[string]int
}

func newSlogNames(members []slogMember) *slogNames {
	names := &slogNames{
		natural:  make(map[string]bool),
		reserved: make(map[string]bool),
		used:     make(map[string]bool),
		suffixes: make(map[string]int),
	}
	names.reserve(members)
	return names
}

func (n *slogNames) reserve(members []slogMember) {
	for _, member := range members {
		if member.group && member.name == "" {
			n.reserve(member.children)
			continue
		}
		n.reserved[member.name] = true
		if !member.generated {
			n.natural[member.name] = true
		}
	}
}

func (s slogScope) claim(member slogMember) (string, bool) {
	name := member.name
	if member.generated && s.conflicts(member, name) {
		return s.alias(member)
	}
	s.names.used[name] = true
	return name, true
}

func (s slogScope) conflicts(member slogMember, name string) bool {
	n := s.names
	if n.natural[name] || n.used[name] {
		return true
	}
	if s.text == nil {
		return false
	}
	path, ok := textSlogPath(s.path, name)
	return ok && s.text.overlaps(path, member.group)
}

func (s slogScope) alias(member slogMember) (string, bool) {
	base, n := member.name, s.names
	history, key := s.aliasHistory(member)
	for i := history[key] + 1; ; i++ {
		suffix := "_" + strconv.Itoa(i)
		if len(base)+len(suffix) > maxValueBytes {
			return "", false
		}
		name := base + suffix
		if !n.reserved[name] && !s.conflicts(member, name) {
			n.reserved[name], n.used[name], history[key] = true, true, i
			return name, true
		}
	}
}

func (s slogScope) aliasHistory(member slogMember) (map[string]int, string) {
	if s.text != nil && !member.group {
		if path, ok := textSlogPath(s.path, member.name); ok {
			return s.text.suffixes, path
		}
	}
	return s.names.suffixes, member.name
}

type slogScope struct {
	path  string
	names *slogNames
	text  *slogTextNames
	check bool
}

type slogTextNames struct {
	paths    []string
	used     map[string]bool
	suffixes map[string]int
}

func (n *slogTextNames) collect(members []slogMember, path string) {
	for _, member := range members {
		if !member.generated {
			n.collectMember(member, path)
		}
	}
}

func (n *slogTextNames) collectMember(member slogMember, path string) {
	if !member.group || member.name != "" {
		var ok bool
		if path, ok = textSlogPath(path, member.name); !ok {
			return
		}
	}
	if member.group {
		n.collect(member.children, path)
	} else {
		n.paths = append(n.paths, path)
	}
}

func (n slogTextNames) overlaps(path string, group bool) bool {
	if n.used[path] {
		return true
	}
	if _, found := slices.BinarySearch(n.paths, path); found {
		return true
	}
	if !group {
		return false
	}
	prefix := path + "."
	i, _ := slices.BinarySearch(n.paths, prefix)
	return i < len(n.paths) && strings.HasPrefix(n.paths[i], prefix)
}

func (w *attrWalk) rootAttrs(members []slogMember) []slog.Attr {
	scope := slogScope{names: newSlogNames(members)}
	if w.wire.mode != slogCustom {
		for _, key := range [...]string{slog.TimeKey, slog.LevelKey, slog.MessageKey, slog.SourceKey} {
			scope.names.used[key] = true
		}
	}
	if w.wire.mode == slogText {
		scope.text = &slogTextNames{used: make(map[string]bool), suffixes: make(map[string]int)}
		scope.text.collect(members, "")
		slices.Sort(scope.text.paths)
	}
	return w.attrs(members, scope).attrs
}

type slogOutput struct {
	attrs []slog.Attr
	bytes int
}

func (w *attrWalk) attrs(members []slogMember, scope slogScope) slogOutput {
	out := slogOutput{attrs: make([]slog.Attr, 0, len(members)), bytes: 2}
	for _, member := range members {
		if attr, groupBytes, ok := w.memberAttr(member, scope); ok {
			w.addSlogAttr(&out, attr, groupBytes, scope.check)
		}
	}
	return out
}

func (w *attrWalk) addSlogAttr(out *slogOutput, attr slog.Attr, groupBytes int, check bool) {
	if check && out.bytes <= sanitizeJSONRendered {
		out.bytes += w.jsonSlogMemberSize(attr, groupBytes)
		if len(out.attrs) != 0 {
			out.bytes++
		}
	}
	out.attrs = append(out.attrs, attr)
}

func (w *attrWalk) memberAttr(member slogMember, scope slogScope) (slog.Attr, int, bool) {
	if member.group && member.name == "" {
		return w.finishSlogGroup("", w.attrs(member.children, w.groupScope(scope)), scope)
	}
	name, ok := w.claimSlogName(member, scope)
	if !ok {
		return slog.Attr{}, 0, false
	}
	path, ok := w.appendPath(scope.path, name)
	if !ok {
		return slog.Attr{}, 0, false
	}
	if member.group {
		nested := slogScope{path: path, names: newSlogNames(member.children), text: scope.text}
		return w.finishSlogGroup(name, w.attrs(member.children, w.groupScope(nested)), scope)
	}
	scope.rememberTextName(member, path)
	return newNamedSlogAttr(name, member.value), 0, true
}

func (w *attrWalk) claimSlogName(member slogMember, scope slogScope) (string, bool) {
	name, ok := scope.claim(member)
	return name, ok && (name == member.name || w.safeName(name))
}

func (s slogScope) rememberTextName(member slogMember, path string) {
	if member.generated && s.text != nil {
		s.text.used[path] = true
	}
}

func newNamedSlogAttr(name string, value slog.Value) slog.Attr {
	attr := slog.Attr{Value: value}
	attr.Key = name
	return attr
}

type slogBinding struct {
	prev    *slogBinding
	members []slogMember
	group   slogMember
}

func prependSlogBindings(bindings *slogBinding, tail []slogMember) []slogMember {
	if bindings == nil {
		return tail
	}
	var chain []*slogBinding
	for step := bindings; step != nil; step = step.prev {
		chain = append(chain, step)
	}
	return mergeSlogBindings(chain, tail)
}

func mergeSlogBindings(chain []*slogBinding, tail []slogMember) []slogMember {
	var members []slogMember
	for i, step := range slices.Backward(chain) {
		if step.group.present {
			group := step.group
			group.children = mergeSlogBindings(chain[:i], tail)
			return append(members, group)
		}
		members = append(members, step.members...)
	}
	return append(members, tail...)
}
