package redact

func (s *jsonSanitizer) str(value string) string {
	out := s.r.Redact(value)
	s.left -= jsonStringLen(out)
	return out
}
