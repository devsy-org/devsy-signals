package redact

func (s *jsonSanitizer) str(value string) string {
	if s.r.matchesString(value) {
		return s.mask()
	}
	out := s.r.Redact(value)
	s.left -= jsonStringLen(out)
	return out
}
