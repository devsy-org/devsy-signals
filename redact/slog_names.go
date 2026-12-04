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
	for i := n.suffixes[base] + 1; ; i++ {
		suffix := "_" + strconv.Itoa(i)
		if len(base)+len(suffix) > maxValueBytes {
			return "", false
		}
		name := base + suffix
		if !n.reserved[name] && !s.conflicts(member, name) {
			n.reserved[name], n.used[name], n.suffixes[base] = true, true, i
			return name, true
		}
	}
}

type slogScope struct {
	path  string
	names *slogNames
	text  *slogTextNames
}

type slogTextNames struct{ paths []string }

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
	if w.wire.mode == slogText {
		scope.text = &slogTextNames{}
		scope.text.collect(members, "")
		slices.Sort(scope.text.paths)
	}
	return w.attrs(members, scope)
}

func (w *attrWalk) attrs(members []slogMember, scope slogScope) []slog.Attr {
	out := make([]slog.Attr, 0, len(members))
	for _, member := range members {
		if attr, ok := w.memberAttr(member, scope); ok {
			out = append(out, attr)
		}
	}
	return out
}

func (w *attrWalk) memberAttr(member slogMember, scope slogScope) (slog.Attr, bool) {
	if member.group && member.name == "" {
		return makeSlogGroup("", w.attrs(member.children, scope))
	}
	name, ok := scope.claim(member)
	if !ok || (name != member.name && !w.safeName(name)) {
		return slog.Attr{}, false
	}
	path, ok := w.appendPath(scope.path, name)
	if !ok {
		return slog.Attr{}, false
	}
	if member.group {
		children := w.attrs(
			member.children,
			slogScope{path: path, names: newSlogNames(member.children), text: scope.text},
		)
		return makeSlogGroup(name, children)
	}
	return newNamedSlogAttr(name, member.value), true
}

func makeSlogGroup(name string, children []slog.Attr) (slog.Attr, bool) {
	if len(children) == 0 {
		return slog.Attr{}, false
	}
	return newNamedSlogAttr(name, slog.GroupValue(children...)), true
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
