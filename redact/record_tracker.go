package redact

// deepRecord finds the end of a masked record without growing the stack.
type deepRecord struct {
	depth  int
	quoted bool
	escape bool
}

func (d *deepRecord) feed(c byte) {
	if d.quoted {
		d.feedQuoted(c)
		return
	}
	switch c {
	case '"':
		d.quoted = true
	case '{', '[':
		d.depth++
	case '}', ']':
		d.depth--
	}
}

func (d *deepRecord) feedQuoted(c byte) {
	switch {
	case d.escape:
		d.escape = false
	case c == '\\':
		d.escape = true
	case c == '"':
		d.quoted = false
	}
}
