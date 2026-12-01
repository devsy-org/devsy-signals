package redact

import (
	"errors"
	"strings"
	"sync"
)

// streamLineLimit bounds one record, which may span several lines.
const streamLineLimit = 64 * 1024

type Stream struct {
	mu        sync.Mutex
	base      *Redactor
	line      []byte
	lineStart int64
	offset    int64
	search    matchScan
	records   []streamRecord
	// head is the first record not yet written. Records before it are spent;
	// they are dropped in one copy when they are half the slice, so the work
	// per record stays constant on average.
	head int
	// moved counts the records that compaction copied, for the cost test.
	moved       int
	secrets     []byteSpan
	recordStart int64
	members     memberMasker
}

type streamRecord struct {
	data       []byte
	start, end int64
	delimiter  byte
}

type byteSpan struct {
	start, end int64
	width      int64
}

// ErrStreamValues is returned by NewStream for a Redactor that holds
// registered values or environment values. A Stream applies built-in rules
// only until the cross-record rules for registered values arrive: a registered
// value that equals a credential name replaces the key before the member stage
// reads it, and the value under it then passes.
var ErrStreamValues = errors.New("redact: a Stream does not take registered values yet")

// NewStream returns a Stream that applies the built-in rules of the Redactor.
// It fails closed with ErrStreamValues when the Redactor holds registered
// values. A nil Redactor stands for the defaults.
func NewStream(redactor *Redactor) (*Stream, error) {
	if redactor != nil && len(redactor.values) > 0 {
		return nil, ErrStreamValues
	}
	return openStream(redactor), nil
}

// openStream builds a Stream without the restriction on registered values, for
// the tests of the cross-record rules that a later change exposes.
func openStream(redactor *Redactor) *Stream {
	if redactor == nil {
		redactor = &Redactor{}
	}
	return &Stream{base: redactor.streamSafe()}
}

// streamSafe returns a redactor that writes the default mask. The record rules
// read what the member stage wrote, and a configured mask can change how they
// read the bytes around it: with the mask "pass", the text pass followed by
// word becomes password. A custom mask for a Stream is left for a later change.
func (r *Redactor) streamSafe() *Redactor {
	safe := *r
	safe.mask = defaultMask
	return &safe
}

func (s *Stream) RedactChunk(chunk string) string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBase()

	var output strings.Builder
	s.feed(s.maskMembers(chunk), &output)
	return output.String()
}

func (s *Stream) Flush() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureBase()

	var output strings.Builder
	s.feed(s.members.flush(), &output)
	if s.offset > s.recordStart {
		s.finishLine(0)
	}
	s.drain(&output, s.offset)
	s.search = matchScan{}
	s.offset, s.lineStart, s.recordStart = 0, 0, 0
	s.secrets = nil
	return output.String()
}

func (s *Stream) feed(chunk string, output *strings.Builder) {
	for chunk != "" {
		i := strings.IndexAny(chunk, "\r\n")
		if i < 0 {
			s.ingest(chunk, 0)
			break
		}
		s.ingest(chunk[:i], chunk[i])
		chunk = chunk[i+1:]
		s.drain(output, s.safeOffset())
	}
	s.drain(output, s.safeOffset())
}

// ensureBase makes a zero Stream fail closed under the default rules.
func (s *Stream) ensureBase() {
	if s.base == nil {
		s.base = &Redactor{}
	}
}

// maskMembers runs before the record rules, on the bytes as they came in: a
// record rule that replaced a key or the opening bracket of a value would
// otherwise hide the member, and the lines under it would pass.
func (s *Stream) maskMembers(text string) string {
	s.members.mask = s.base.jsonMask()
	return s.members.write(text)
}

func (s *Stream) ingest(text string, delimiter byte) {
	s.buffer(text)
	s.scan(text)
	if delimiter != 0 {
		s.scanDelimiter(delimiter)
		s.finishLine(delimiter)
	}
}

// buffer holds the record in s.line up to streamLineLimit. A record the line
// cannot hold is dropped here and masked whole.
func (s *Stream) buffer(text string) {
	switch {
	case len(text) > streamLineLimit-len(s.line):
		s.line = nil
	default:
		s.line = append(s.line, text...)
	}
}

func (s *Stream) scan(text string) {
	if s.base.matcher == nil {
		s.offset += int64(len(text))
		return
	}
	for i := range len(text) {
		s.scanByte(text[i], false)
	}
}

func (s *Stream) scanDelimiter(delimiter byte) {
	if s.base.matcher == nil {
		s.offset++
		return
	}
	s.scanByte(delimiter, true)
}

func (s *Stream) scanByte(value byte, delimiter bool) {
	matcher := s.base.matcher
	if !s.search.started {
		s.search = matcher.start()
	}
	s.search = matcher.advance(s.search, value)
	s.offset++
	longest := int64(s.search.longest())
	start := s.offset - longest
	if longest > 0 && (delimiter || start < s.lineStart) {
		s.addSecret(byteSpan{start: start, end: s.offset})
	}
}

func (s *Stream) addSecret(span byteSpan) {
	s.secrets = appendSpan(s.secrets, span)
}

func appendSpan(spans []byteSpan, span byteSpan) []byteSpan {
	for len(spans) != 0 {
		previous := spans[len(spans)-1]
		if previous.end <= span.start {
			break
		}
		if previous.start < span.start {
			span.start = previous.start
			span.width = previous.width
		} else if previous.start == span.start {
			span.width = max(previous.width, span.width)
		}
		spans = spans[:len(spans)-1]
	}
	return append(spans, span)
}

func (s *Stream) finishLine(delimiter byte) {
	s.lineStart = s.offset
	s.closeRecord(delimiter)
}

func (s *Stream) closeRecord(delimiter byte) {
	record := streamRecord{
		data: s.line, start: s.recordStart, end: s.offset,
		delimiter: delimiter,
	}
	s.records = append(s.records, record)
	s.line = nil
	s.recordStart = s.offset
}

func (s *Stream) safeOffset() int64 {
	if !s.search.started {
		return s.offset
	}
	return s.offset - int64(s.search.proper())
}

func (s *Stream) drain(output *strings.Builder, limit int64) {
	for s.head < len(s.records) && s.records[s.head].end <= limit {
		s.writeRecord(output, s.records[s.head])
		s.records[s.head] = streamRecord{}
		s.head++
	}
	s.compactRecords()
	for len(s.secrets) > 0 && s.secrets[0].end <= s.recordStart && s.head == len(s.records) {
		s.secrets = s.secrets[1:]
	}
}

// compactRecords drops the spent records once they are half the slice, so the
// slice holds at most twice the pending records and each copy moves no more
// records than were spent since the last one. Nothing pending drops them all
// without a move.
func (s *Stream) compactRecords() {
	if s.head*2 < len(s.records) {
		return
	}
	kept := copy(s.records, s.records[s.head:])
	s.moved += kept
	clear(s.records[kept:])
	s.records, s.head = s.records[:kept], 0
}

func (s *Stream) writeRecord(output *strings.Builder, record streamRecord) {
	for len(s.secrets) > 0 && s.secrets[0].end <= record.start {
		s.secrets = s.secrets[1:]
	}
	output.WriteString(s.recordText(record))
	if record.delimiter != 0 {
		output.WriteByte(record.delimiter)
	}
}

func (s *Stream) recordText(record streamRecord) string {
	switch {
	case record.contentLength() == 0:
		return ""
	case record.contentLength() > streamLineLimit:
		return s.base.jsonMask()
	case len(s.secrets) > 0 && s.secrets[0].start < record.end:
		return s.base.jsonMask()
	default:
		return s.base.Redact(string(record.data))
	}
}

func (r streamRecord) contentLength() int64 {
	length := r.end - r.start
	if r.delimiter != 0 {
		length--
	}
	return length
}
