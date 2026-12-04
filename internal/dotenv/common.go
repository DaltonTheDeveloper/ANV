package dotenv

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var Err = errors.New("dotenv input refused")

// Parse accepts CRLF/LF, optional export, whitespace, comments, single/double
// quotes and quoted multiline values. It never expands variables, evaluates
// commands or reads the host environment. Dollar signs and backticks are data.
func Parse(r io.Reader) (map[string]string, error) {
	b, e := io.ReadAll(io.LimitReader(r, 1048577))
	if e != nil || len(b) > 1048576 || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, Err
	}
	s := strings.TrimPrefix(string(b), "\ufeff")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	for _, c := range s {
		if c < 32 && c != '\n' && c != '\t' || c == 127 {
			return nil, Err
		}
	}
	out := map[string]string{}
	seen := map[string]bool{}
	i := 0
	space := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	comment := func() {
		for i < len(s) && s[i] != '\n' {
			i++
		}
	}
	for i < len(s) {
		space()
		if i == len(s) {
			break
		}
		if s[i] == '#' {
			comment()
			continue
		}
		if s[i] == '\n' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "export ") || strings.HasPrefix(s[i:], "export\t") {
			i += len("export")
			space()
		}
		start := i
		for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' {
			i++
		}
		key := s[start:i]
		if !name.MatchString(key) || seen[strings.ToUpper(key)] {
			return nil, Err
		}
		space()
		if i == len(s) || s[i] != '=' {
			return nil, Err
		}
		i++
		space()
		value := ""
		if i < len(s) && (s[i] == '\'' || s[i] == '"') {
			quote := s[i]
			i++
			var v strings.Builder
			closed := false
			for i < len(s) {
				c := s[i]
				i++
				if c == quote {
					closed = true
					break
				}
				if quote == '"' && c == '\\' {
					if i == len(s) {
						return nil, Err
					}
					escape := s[i]
					i++
					switch escape {
					case 'n':
						c = '\n'
					case 'r':
						c = '\r'
					case 't':
						c = '\t'
					case '\\', '"', '$':
						c = escape
					default:
						return nil, Err
					}
				}
				v.WriteByte(c)
				if v.Len() > 65536 {
					return nil, Err
				}
			}
			if !closed {
				return nil, Err
			}
			value = v.String()
			space()
			if i < len(s) && s[i] == '#' {
				comment()
			}
			if i < len(s) && s[i] != '\n' {
				return nil, Err
			}
		} else {
			start = i
			for i < len(s) && s[i] != '\n' {
				if s[i] == '#' && (i == start || s[i-1] == ' ' || s[i-1] == '\t') {
					break
				}
				i++
			}
			value = strings.TrimRight(s[start:i], " \t")
			if i < len(s) && s[i] == '#' {
				comment()
			}
			if len(value) > 65536 {
				return nil, Err
			}
		}
		out[key] = value
		seen[strings.ToUpper(key)] = true
		if len(out) > 4096 {
			return nil, Err
		}
	}
	if Validate(out) != nil {
		return nil, Err
	}
	return out, nil
}

// Validate enforces portable names and rejects Windows case-fold collisions.
func Validate(m map[string]string) error {
	if len(m) == 0 || len(m) > 4096 {
		return Err
	}
	seen := map[string]bool{}
	for k, v := range m {
		if !name.MatchString(k) || seen[strings.ToUpper(k)] || len(v) > 65536 || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return Err
		}
		seen[strings.ToUpper(k)] = true
	}
	return nil
}
