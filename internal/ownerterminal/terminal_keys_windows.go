package ownerterminal

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// Bounded key state preserves repeat counts and UTF16 pairs without allocating
// a repeat-sized buffer. Ordinary key releases are ignored; Windows' specific
// text-bearing VK_MENU release completes Alt+numpad/ConPTY Unicode composition.
// See dotnet/runtime's System.Console ConsolePal.Windows.cs IsReadKeyEvent.
type windowsKeys struct {
	sequence         [16]byte
	length, offset   int
	repeat           uint16
	high, highRepeat uint16
}

func (k *windowsKeys) take(dst []byte) int {
	n := 0
	for n < len(dst) && k.repeat > 0 {
		count := copy(dst[n:], k.sequence[k.offset:k.length])
		n += count
		k.offset += count
		if k.offset == k.length {
			k.offset = 0
			k.repeat--
		}
	}
	return n
}

func (k *windowsKeys) feed(event windowsInputRecord) error {
	if event.kind != 1 {
		return nil
	}
	composed := event.down == 0 && event.virtual == windows.VK_MENU && event.char != 0
	if event.down == 0 && !composed {
		return nil
	}
	if k.repeat != 0 {
		return Err
	}
	if event.down != 0 && event.down != 1 || event.repeat == 0 {
		return Err
	}
	control := event.control&(0x4|0x8) != 0
	altPressed := event.control&(0x1|0x2) != 0
	shift := event.control&0x10 != 0
	// Inbox ConPTY CharToKeyEvents can synthesize an Alt+numpad sequence for
	// unmappable text. Its digit/modifier intermediates aren't typed text. They
	// may occur between the two UTF16 text-release records of a surrogate pair.
	numpad := event.virtual >= windows.VK_NUMPAD0 && event.virtual <= windows.VK_NUMPAD9
	if event.control&0x100 == 0 { // non-enhanced navigation keys are the NumLock-off keypad
		numpad = numpad || event.virtual == windows.VK_CLEAR || event.virtual == windows.VK_INSERT || event.virtual >= windows.VK_PRIOR && event.virtual <= windows.VK_DOWN
	}
	if !composed && altPressed && !control && !shift && numpad {
		return nil
	}
	if event.char == 0 {
		switch event.virtual {
		case windows.VK_SHIFT, windows.VK_CONTROL, windows.VK_MENU, windows.VK_LSHIFT, windows.VK_RSHIFT, windows.VK_LCONTROL, windows.VK_RCONTROL, windows.VK_LMENU, windows.VK_RMENU:
			return nil
		}
	}
	ch := event.char
	if 0xd800 <= ch && ch <= 0xdbff {
		if k.high != 0 {
			return Err
		}
		k.high, k.highRepeat = ch, event.repeat
		return nil
	}
	var runeValue rune
	if 0xdc00 <= ch && ch <= 0xdfff {
		if k.high == 0 || k.highRepeat != event.repeat {
			return Err
		}
		runeValue = utf16.DecodeRune(rune(k.high), rune(ch))
		k.high, k.highRepeat = 0, 0
	} else {
		if k.high != 0 {
			return Err
		}
		runeValue = rune(ch)
	}
	// Completed composition is text even if the key-state snapshot still has
	// Alt set. Real Alt shortcuts and AltGr retain their existing semantics.
	alt := !composed && altPressed && !(event.control&0x1 != 0 && control)
	sequence := ""
	if runeValue != 0 {
		if event.virtual == windows.VK_BACK && runeValue == '\b' && !control {
			runeValue = 0x7f
		}
		if event.virtual == windows.VK_TAB && shift {
			sequence = "\x1b[Z"
		} else {
			sequence = string(runeValue)
			if alt {
				sequence = "\x1b" + sequence
			}
		}
	} else if control && event.virtual == windows.VK_SPACE {
		sequence = "\x00"
	} else {
		mod := 1
		if shift {
			mod++
		}
		if alt {
			mod += 2
		}
		if control {
			mod += 4
		}
		final := map[uint16]string{windows.VK_UP: "A", windows.VK_DOWN: "B", windows.VK_RIGHT: "C", windows.VK_LEFT: "D", windows.VK_HOME: "H", windows.VK_END: "F"}[event.virtual]
		if final != "" {
			sequence = "\x1b["
			if mod != 1 {
				sequence += "1;" + strconv.Itoa(mod)
			}
			sequence += final
		} else {
			number := map[uint16]int{windows.VK_INSERT: 2, windows.VK_DELETE: 3, windows.VK_PRIOR: 5, windows.VK_NEXT: 6, windows.VK_F5: 15, windows.VK_F6: 17, windows.VK_F7: 18, windows.VK_F8: 19, windows.VK_F9: 20, windows.VK_F10: 21, windows.VK_F11: 23, windows.VK_F12: 24}[event.virtual]
			if number != 0 {
				sequence = "\x1b[" + strconv.Itoa(number)
				if mod != 1 {
					sequence += ";" + strconv.Itoa(mod)
				}
				sequence += "~"
			} else if event.virtual >= windows.VK_F1 && event.virtual <= windows.VK_F4 {
				final := string(rune('P' + event.virtual - windows.VK_F1))
				if mod == 1 {
					sequence = "\x1bO" + final
				} else {
					sequence = "\x1b[1;" + strconv.Itoa(mod) + final
				}
			}
		}
	}
	if sequence == "" {
		return nil
	}
	if len(sequence) > len(k.sequence) || !utf8.ValidString(sequence) {
		return Err
	}
	clear(k.sequence[:])
	copy(k.sequence[:], sequence)
	k.length, k.offset, k.repeat = len(sequence), 0, event.repeat
	return nil
}
