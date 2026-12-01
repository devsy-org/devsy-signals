package redact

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
