package redact

import (
	"unicode/utf16"
	"unicode/utf8"
)

type pemJSONPhase uint8

const (
	pemJSONStart pemJSONPhase = iota
	pemJSONGroup
	pemJSONString
	pemJSONDone
	pemJSONRejected
)

// Wait for a complete JSON line before trusting a decoded END. A malformed
// quoted fragment must not close a block.
type pemJSONRoll struct {
	scanner jsonScanner
	phase   pemJSONPhase
	roll    pemRoll
	unit    rune
	high    rune
	escaped bool
}

func (j *pemJSONRoll) feed(text string) {
	for i := range len(text) {
		j.step(text[i])
		if j.phase == pemJSONRejected {
			return
		}
	}
}

func (j *pemJSONRoll) step(c byte) {
	switch j.phase {
	case pemJSONStart:
		j.start(c)
	case pemJSONGroup, pemJSONString:
		j.read(c)
	case pemJSONDone:
		if !isJSONSpace(c) {
			j.phase = pemJSONRejected
		}
	case pemJSONRejected:
	}
}

func (j *pemJSONRoll) start(c byte) {
	switch {
	case isJSONSpace(c):
	case c == '"':
		j.phase = pemJSONString
		j.scanner.beginString(false)
	case c == '{' || c == '[':
		j.phase = pemJSONGroup
		j.scanner.feed(c)
	default:
		j.phase = pemJSONRejected
	}
}

func (j *pemJSONRoll) read(c byte) {
	inString, escape, hex := j.scanner.state == scanString, j.scanner.escape, j.scanner.hex
	switch j.scanner.feed(c) {
	case statusInvalid:
		j.phase = pemJSONRejected
	case statusDone:
		j.phase = pemJSONDone
	case statusIdle, statusOpen:
		if inString {
			j.readString(c, escape, hex)
		}
	}
}

func (j *pemJSONRoll) readString(c byte, escape bool, hex uint8) {
	switch {
	case j.scanner.state != scanString:
		j.flushHigh()
		j.roll.m = newPEMMatcher(j.roll.open, j.roll.label)
		if j.phase == pemJSONString {
			j.phase = pemJSONDone
		}
	case hex != 0:
		j.unit = j.unit<<4 | hexValue(c)
		if hex == 1 {
			j.writeRune(j.unit)
		}
	case escape:
		j.escaped = true
		j.unit = 0
		if c != 'u' {
			j.writeRune(rune(simpleEscapeByte(c)))
		}
	case c != '\\':
		j.flushHigh()
		j.roll.writeByte(c)
	}
}

func (j *pemJSONRoll) writeRune(r rune) {
	if j.high != 0 && r >= 0xdc00 && r <= 0xdfff {
		r = utf16.DecodeRune(j.high, r)
		j.high = 0
	}
	j.flushHigh()
	if r >= 0xd800 && r <= 0xdbff {
		j.high = r
		return
	}
	j.writeRuneBytes(r)
}

func (j *pemJSONRoll) writeRuneBytes(r rune) {
	var b [utf8.UTFMax]byte
	for _, c := range utf8.AppendRune(b[:0], r) {
		j.roll.writeByte(c)
	}
}

func (j *pemJSONRoll) flushHigh() {
	if j.high == 0 {
		return
	}
	j.high = 0
	j.writeRuneBytes(utf8.RuneError)
}

func (j *pemJSONRoll) changesBlock(raw pemRoll) bool {
	if j.phase != pemJSONDone || !j.escaped {
		return false
	}
	return j.roll.closed && !raw.closed || j.roll.open && (!raw.open || j.roll.label != raw.label)
}
