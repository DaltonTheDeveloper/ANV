package ownerterminal

import (
	"bytes"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxSequence = 128

// No partial escape prefix is ever written to the owner emulator. A refusal
// terminates the stream; prior displayed bytes cannot be recalled.
type screenFilter struct {
	pending []byte
	refused bool
}

func (f *screenFilter) fail() ([]byte, error) {
	f.pending = nil
	f.refused = true
	return nil, Err
}

func (f *screenFilter) feed(p []byte) ([]byte, error) {
	if f.refused || len(p) > 65536 {
		return f.fail()
	}
	data := make([]byte, 0, len(f.pending)+len(p))
	data = append(data, f.pending...)
	data = append(data, p...)
	f.pending = nil
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		b := data[i]
		if b == 0x1b {
			n, more, ok := safeEscape(data[i:])
			if !ok {
				return f.fail()
			}
			if more {
				f.pending = append([]byte(nil), data[i:]...)
				return out, nil
			}
			out = append(out, data[i:i+n]...)
			i += n
			continue
		}
		if b < 0x20 || b == 0x7f {
			if b != '\n' && b != '\r' && b != '\t' && b != '\b' {
				return f.fail()
			}
			out = append(out, b)
			i++
			continue
		}
		if b < utf8.RuneSelf {
			out = append(out, b)
			i++
			continue
		}
		if !utf8.FullRune(data[i:]) {
			f.pending = append([]byte(nil), data[i:]...)
			return out, nil
		}
		r, n := utf8.DecodeRune(data[i:])
		if n == 1 && r == utf8.RuneError || unicode.IsControl(r) {
			return f.fail()
		}
		out = append(out, data[i:i+n]...)
		i += n
	}
	return out, nil
}

func (f *screenFilter) end() error {
	if f.refused || len(f.pending) != 0 {
		return Err
	}
	return nil
}

func safeEscape(p []byte) (int, bool, bool) {
	if len(p) < 2 {
		return 0, true, true
	}
	switch p[1] {
	case '7', '8', 'D', 'E', 'M':
		return 2, false, true
	case '(':
		if len(p) < 3 {
			return 0, true, true
		}
		return 3, false, p[2] == 'B'
	case '[':
		for i := 2; i < len(p); i++ {
			if i >= maxSequence {
				return 0, false, false
			}
			b := p[i]
			if b >= 0x40 && b <= 0x7e {
				return i + 1, false, safeCSI(p[2:i], b)
			}
			if !(b >= '0' && b <= '9' || b == ';' || b == ':' || b == '?' || b == ' ') {
				return 0, false, false
			}
		}
		return 0, len(p) < maxSequence, len(p) < maxSequence
	default:
		return 0, false, false
	}
}

func numbers(p []byte, limit int, colon bool) ([]int, bool) {
	if len(p) == 0 {
		return nil, true
	}
	if colon {
		p = bytes.ReplaceAll(p, []byte{':'}, []byte{';'})
	}
	parts := strings.Split(string(p), ";")
	if len(parts) > 32 {
		return nil, false
	}
	values := make([]int, 0, len(parts))
	for _, part := range parts {
		if len(part) > 4 {
			return nil, false
		}
		value := 0
		if part != "" {
			for _, b := range []byte(part) {
				if b < '0' || b > '9' {
					return nil, false
				}
			}
			var e error
			value, e = strconv.Atoi(part)
			if e != nil {
				return nil, false
			}
		}
		if value > limit {
			return nil, false
		}
		values = append(values, value)
	}
	return values, true
}

func safeCSI(body []byte, final byte) bool {
	if final == 'm' {
		_, ok := numbers(body, 255, true)
		return ok
	}
	if final == 'q' {
		if len(body) < 1 || body[len(body)-1] != ' ' {
			return false
		}
		values, ok := numbers(body[:len(body)-1], 6, false)
		return ok && len(values) <= 1
	}
	if final == 'h' || final == 'l' {
		if len(body) < 2 || body[0] != '?' {
			return false
		}
		values, ok := numbers(body[1:], 2026, false)
		if !ok || len(values) == 0 || len(values) > 3 {
			return false
		}
		for _, value := range values {
			if value != 25 && value != 2004 && value != 2026 {
				return false
			}
		}
		return true
	}
	values, ok := numbers(body, 4096, false)
	if !ok {
		return false
	}
	switch final {
	case 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'a', 'd', 'e', '`', 'X', 'P', '@', 'L', 'M', 'S', 'T':
		return len(values) <= 1
	case 'H', 'f':
		return len(values) <= 2
	case 'J', 'K':
		return len(values) == 0 || len(values) == 1 && values[0] <= 2
	case 's', 'u':
		return len(values) == 0
	case 'r':
		return len(values) == 0 || len(values) == 2 && values[0] > 0 && values[0] < values[1]
	default:
		return false
	}
}
