package redact

import (
	"bytes"
	"encoding/json"
)

// validJSONLine skips json.Valid for text that cannot be JSON: a failed
// Valid formats an error, which costs hundreds of bytes per line.
func validJSONLine(line []byte) bool {
	trimmed := bytes.TrimLeft(line, " \t\r\n")
	if len(trimmed) == 0 || bytes.IndexByte([]byte("{[\"-0123456789tfn"), trimmed[0]) < 0 {
		return false
	}
	return json.Valid(line)
}
