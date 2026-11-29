package redact

// memberOutKeep is the largest output buffer kept between writes; a bigger
// one came from a big chunk and is released rather than held.
const memberOutKeep = 64 * 1024

const (
	maxMemberKey = 64
	// memberEscapedKeyMax bounds a key that holds an escape, whose raw form can
	// be six bytes for each decoded one.
	memberEscapedKeyMax = 6 * maxMemberKey
	memberHeldCap       = 2*memberEscapedKeyMax + 2
)

const (
	memberText        = iota // outside any member
	memberKey                // after an opening quote
	memberAfterKey           // after the closing quote, before ':'
	memberBeforeValue        // after ':'
	memberValue              // swallowing a sensitive value
)

// memberMasker replaces the value of every quoted key whose name holds a
// credential word, keeping the key and the punctuation. It reads bytes, so a
// member is found after any prefix, alone on a line, in pretty JSON or in a
// single-quoted dict, and the result does not depend on chunk edges. It holds
// only a key candidate, never a line. It runs on the output of a Stream, so
// the line state of the stream (wide lines, folded headers) is never changed
// by a shorter value. mask is the JSON-encoded mask, quotes included.
type memberMasker struct {
	mask    string
	out     []byte
	held    [memberHeldCap]byte
	heldLen int
	keyEnd  int
	state   int
	quote   byte
	depth   int
	esc     bool
	// keyEsc is set after a backslash in a key, so the next byte is escaped.
	keyEsc bool
	// keyEscaped is set when the key holds a backslash.
	keyEscaped bool
	sensitive  bool
}

func (w *memberMasker) write(text string) string {
	w.out = w.out[:0]
	for i := range len(text) {
		w.step(text[i])
	}
	result := string(w.out)
	if cap(w.out) > memberOutKeep {
		w.out = nil
	}
	return result
}

// flush returns the key candidate that was still pending.
func (w *memberMasker) flush() string {
	text := string(w.held[:w.heldLen])
	w.heldLen, w.state = 0, memberText
	return text
}

func (w *memberMasker) step(c byte) {
	switch w.state {
	case memberText:
		if c == '"' || c == '\'' {
			w.held[0], w.heldLen, w.state, w.quote = c, 1, memberKey, c
			w.keyEsc, w.keyEscaped = false, false
			return
		}
		w.out = append(w.out, c)
	case memberKey:
		w.key(c)
	case memberAfterKey:
		w.afterKey(c)
	case memberBeforeValue:
		w.beforeValue(c)
	default:
		w.value(c)
	}
}

func (w *memberMasker) hold(c byte) {
	w.held[w.heldLen] = c
	w.heldLen++
}

func (w *memberMasker) key(c byte) {
	switch {
	case isLineBreakByte(c):
		w.abandon(c)
	case w.keyEsc:
		w.keyEsc = false
		w.hold(c)
	case c == w.quote:
		w.closeKey(c)
	case w.heldLen > w.keyLimit():
		w.abandon(c)
	default:
		w.keyEsc = c == '\\'
		w.keyEscaped = w.keyEscaped || w.keyEsc
		w.hold(c)
	}
}

func (w *memberMasker) keyLimit() int {
	if w.keyEscaped {
		return memberEscapedKeyMax
	}
	return maxMemberKey
}

// closeKey ends a key at its quote. A decoded name as long as a key the
// masker gives up on is given up on too, so an escape cannot lengthen a key.
func (w *memberMasker) closeKey(c byte) {
	if len(decodeMemberName(string(w.held[1:w.heldLen]))) > maxMemberKey {
		w.abandon(c)
		return
	}
	w.keyEnd = w.heldLen
	w.hold(c)
	w.state = memberAfterKey
}

func (w *memberMasker) afterKey(c byte) {
	switch {
	case c == ':':
		name := decodeMemberName(string(w.held[1:w.keyEnd]))
		w.sensitive = memberCredentialName(name)
		w.out = append(append(w.out, w.held[:w.heldLen]...), c)
		w.heldLen, w.state = 0, memberBeforeValue
	case (c == ' ' || c == '\t') && w.heldLen < memberHeldCap:
		w.hold(c)
	default:
		w.abandon(c)
	}
}

// abandon gives up a key candidate: its opening quote is plain text and the
// rest is read again, since a later quote may open a real key.
func (w *memberMasker) abandon(c byte) {
	var rest [memberHeldCap]byte
	n := copy(rest[:], w.held[1:w.heldLen])
	w.out = append(w.out, w.held[0])
	w.heldLen, w.state = 0, memberText
	for _, b := range rest[:n] {
		w.step(b)
	}
	w.step(c)
}

func (w *memberMasker) beforeValue(c byte) {
	switch {
	case isMemberSpace(c):
		w.out = append(w.out, c)
	case !w.sensitive || isMemberEnd(c):
		w.state = memberText
		w.step(c)
	default:
		w.begin(c)
	}
}

func isMemberSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isMemberEnd(c byte) bool {
	return c == ',' || c == '}' || c == ']'
}

func (w *memberMasker) begin(c byte) {
	w.depth, w.quote, w.esc, w.state = 0, 0, false, memberValue
	switch c {
	case '"', '\'':
		w.quote = c
	case '{', '[':
		w.depth = 1
	}
	w.out = append(w.out, w.mask...)
}

func (w *memberMasker) value(c byte) {
	if w.endsBare(c) {
		w.state = memberText
		w.step(c)
		return
	}
	switch {
	case w.esc:
		w.esc = false
	case w.quote != 0:
		w.inString(c)
	default:
		w.nest(c)
	}
}

// endsBare reports the end of an unquoted, unnested value.
func (w *memberMasker) endsBare(c byte) bool {
	return w.depth == 0 && w.quote == 0 && (isMemberEnd(c) || c == '\n' || c == '\r')
}

// nest tracks quotes and brackets of a value outside any string.
func (w *memberMasker) nest(c byte) {
	switch c {
	case '"', '\'':
		w.quote = c
	case '{', '[':
		w.depth++
	case '}', ']':
		if w.depth--; w.depth <= 0 {
			w.state = memberText
		}
	}
}

// inString ends a string at its closing quote. A string value, which cannot
// hold a raw line break, also ends at the end of the line.
func (w *memberMasker) inString(c byte) {
	switch {
	case c == '\\':
		w.esc = true
	case c == w.quote:
		w.quote = 0
		if w.depth == 0 {
			w.state = memberText
		}
	case w.depth == 0 && (c == '\n' || c == '\r'):
		w.state = memberText
	}
}

// memberCredentialName applies the shared credential-word rules, so a JSON
// member is masked exactly when the same key would be masked elsewhere.
func memberCredentialName(name string) bool {
	return credentialKey(name)
}
