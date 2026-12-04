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
	// Diagnostic enum only. No token bytes, body or parameters are retained.
	firstRefusal string
}

func (f *screenFilter) noteRefusal(class string) {
	if f.firstRefusal == "" {
		f.firstRefusal = class
	}
}

func (f *screenFilter) fail() ([]byte, error) {
	f.pending = nil
	f.refused = true
	return nil, Err
}

func (f *screenFilter) feed(p []byte) ([]byte, error) {
	if f.refused || len(p) > 65536 {
		if !f.refused {
			f.noteRefusal("input-bound")
		}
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
				f.noteRefusal(escapeRefusalClass(data[i:]))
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
				f.noteRefusal("c0-or-delete-control")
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
			class := "unicode-control"
			if n == 1 && r == utf8.RuneError {
				class = "invalid-utf8"
				if b >= 0x80 && b <= 0x9f {
					class = "raw-c1-byte"
				}
			} else if r >= 0x80 && r <= 0x9f {
				class = "unicode-c1-control"
			}
			f.noteRefusal(class)
			return f.fail()
		}
		out = append(out, data[i:i+n]...)
		i += n
	}
	return out, nil
}

// Called only AFTER safeEscape has refused these bytes. Exact known tokens
// name a protocol class, never imply support. A prefix cut before the complete
// token stays unknown: later frames cannot revise this first-refusal fact.
func escapeRefusalClass(p []byte) string {
	for _, known := range []struct{ token, class string }{
		{"\x1b[>1u", "kitty-keyboard-push"}, {"\x1b[>3u", "kitty-keyboard-push"},
		{"\x1b[>15u", "kitty-keyboard-push"}, {"\x1b[>31u", "kitty-keyboard-push"},
		{"\x1b[<u", "kitty-keyboard-pop"}, {"\x1b[<1u", "kitty-keyboard-pop"},
		{"\x1b[?u", "kitty-keyboard-query"},
		{"\x1b[?1h", "application-cursor-mode"}, {"\x1b[?1l", "application-cursor-mode"},
		{"\x1b[?7h", "autowrap-mode"}, {"\x1b[?7l", "autowrap-mode"},
		{"\x1b[?12h", "cursor-blink-mode"}, {"\x1b[?12l", "cursor-blink-mode"},
		{"\x1b[?1049h", "alternate-screen-mode"}, {"\x1b[?1049l", "alternate-screen-mode"},
		{"\x1b[?1004h", "focus-mode"}, {"\x1b[?1004l", "focus-mode"},
		{"\x1b[?1000h", "mouse-mode"}, {"\x1b[?1000l", "mouse-mode"},
		{"\x1b[?1006h", "mouse-mode"}, {"\x1b[?1006l", "mouse-mode"},
		{"\x1b(0", "graphics-charset"}, {"\x1b)0", "graphics-charset"},
		{"\x1b=", "application-keypad-mode"}, {"\x1b>", "application-keypad-mode"},
	} {
		if bytes.HasPrefix(p, []byte(known.token)) {
			return known.class
		}
	}
	if len(p) < 2 {
		return "unknown-escape"
	}
	switch p[1] {
	case ']':
		return "osc-envelope"
	case 'P', 'X', '^', '_':
		return "control-string-envelope"
	case '[':
		// Follow the same lexical boundary as safeEscape. Do not inspect or
		// infer a later final byte past an already invalid parameter byte.
		for i := 2; i < len(p); i++ {
			if i >= maxSequence {
				return "escape-bound"
			}
			b := p[i]
			if b >= 0x40 && b <= 0x7e {
				if b == 'm' {
					return "sgr-parameters-refused"
				}
				return "unknown-csi"
			}
			if !(b >= '0' && b <= '9' || b == ';' || b == ':' || b == '?' || b == ' ') {
				return "unknown-csi"
			}
		}
		if len(p) >= maxSequence {
			return "escape-bound"
		}
		return "unknown-csi"
	default:
		return "unknown-escape"
	}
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
