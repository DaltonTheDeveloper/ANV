// Package dotenv parses literal environment documents without evaluation.
package dotenv

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

var name = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ParseLegacy preserves the V1 vault's exact original literal semantics. It is
// deliberately not used for new imports: changing a stored value's whitespace
// interpretation during an upgrade would silently change owner credentials.
// Errors intentionally omit input text, including names and values.
func ParseLegacy(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	s := bufio.NewScanner(io.LimitReader(r, 1048577))
	s.Buffer(make([]byte, 4096), 65536)
	s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	total := 0
	for s.Scan() {
		line := s.Text()
		total += len(line) + 1
		if total > 1048576 {
			return nil, errors.New("dotenv exceeds size limit")
		}
		if !utf8.ValidString(line) || strings.ContainsAny(line, "\x00\r") {
			return nil, errors.New("unsupported dotenv record")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !utf8.ValidString(line) || !ok || !name.MatchString(k) || strings.ContainsAny(v, "\x00\r\"'`\\$") {
			return nil, errors.New("unsupported dotenv record")
		}
		if _, exists := out[k]; exists {
			return nil, errors.New("duplicate dotenv name")
		}
		out[k] = v
	}
	if s.Err() != nil {
		return nil, errors.New("cannot read dotenv")
	}
	if len(out) == 0 {
		return nil, errors.New("dotenv contains no records")
	}
	return out, nil
}
