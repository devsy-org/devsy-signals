package redact

// recordTracker follows JSON records across stream writes, including after
// log prefixes. Bracketed text such as "[INFO]" stays ordinary text.
type recordTracker struct {
	scanner jsonScanner
	deep    deepRecord
	bad     bool
	prev    byte
}

func (t *recordTracker) open() bool {
	return t.scanner.open() || t.deep.depth != 0
}

func (t *recordTracker) feed(c byte) {
	prev := t.prev
	t.prev = c
	switch {
	case t.deep.depth != 0:
		t.deep.feed(c)
	case t.scanner.open():
		t.feedJSON(c)
	case (c == '{' || c == '[') && prev != '"' && !t.bad:
		t.scanner.reset()
		t.scanner.feed(c)
	}
}

func (t *recordTracker) feedJSON(c byte) {
	if t.scanner.feed(c) != statusInvalid {
		return
	}
	t.bad = t.bad || t.maskable(c) || t.scanner.tooDeep
	if t.scanner.tooDeep {
		t.deep = deepRecord{depth: maxScanDepth + 1, last: c}
	}
}

// A break between object members or at a colon inside an array can be
// ordinary log text. A break across an exposed value can hide its boundary.
func (t *recordTracker) maskable(c byte) bool {
	return t.scanner.structured && c != ':' && t.scanner.exposed
}

func (t *recordTracker) finish() bool {
	bad := t.bad || (t.scanner.open() && t.scanner.structured && t.scanner.inValueOrArray())
	*t = recordTracker{scanner: jsonScanner{stack: t.scanner.stack[:0]}}
	return bad
}

// deepRecord finds the end of a masked record without growing the stack.
type deepRecord struct {
	depth  int
	quote  byte
	escape bool
	last   byte
}

func (d *deepRecord) feed(c byte) {
	if d.quote != 0 {
		d.feedQuoted(c)
		return
	}
	if c == '"' || (c == '\'' && d.atToken()) {
		d.quote = c
	} else {
		d.bracket(c)
	}
	if !isJSONSpace(c) {
		d.last = c
	}
}

func (d *deepRecord) bracket(c byte) {
	switch c {
	case '{', '[':
		d.depth++
	case '}', ']':
		d.depth--
	}
}

// An apostrophe inside a bare word does not open a quoted token.
func (d *deepRecord) atToken() bool {
	return d.last == 0 || d.last == '{' || d.last == '[' || d.last == ',' || d.last == ':'
}

func (d *deepRecord) feedQuoted(c byte) {
	switch {
	case d.escape:
		d.escape = false
	case c == '\\':
		d.escape = true
	case c == d.quote:
		d.quote, d.last = 0, c
	}
}
