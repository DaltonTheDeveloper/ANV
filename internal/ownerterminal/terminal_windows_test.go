package ownerterminal

import (
	"bytes"
	"context"
	"os"
	"testing"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestOwnerTerminalWindowsKeyRecordsAndViewport(t *testing.T) {
	if unsafe.Sizeof(windowsInputRecord{}) != 20 || unsafe.Offsetof(windowsInputRecord{}.char) != 14 || unsafe.Offsetof(windowsInputRecord{}.control) != 16 {
		t.Fatal("native INPUT_RECORD layout")
	}
	for _, test := range []struct {
		name     string
		records  []windowsInputRecord
		expected string
	}{
		{"text-repeat", []windowsInputRecord{{kind: 1, down: 1, repeat: 3, char: 'x'}}, "xxx"},
		{"unicode-pair", []windowsInputRecord{{kind: 1, down: 1, repeat: 2, char: 0xd83d}, {kind: 1, down: 1, repeat: 2, char: 0xde00}}, "😀😀"},
		{"arrow", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_UP}}, "\x1b[A"},
		{"control-arrow", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_LEFT, control: 0x8}}, "\x1b[1;5D"},
		{"backspace", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_BACK, char: 8}}, "\x7f"},
		{"shift-tab", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_TAB, char: 9, control: 0x10}}, "\x1b[Z"},
		{"alt-text", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, char: 'a', control: 0x2}}, "\x1ba"},
		{"altgr-text", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, char: '@', control: 0x1 | 0x8}}, "@"},
		{"composed-text-release", []windowsInputRecord{{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: '«', control: 0x20}}, "«"},
		{"composed-text-alt-state", []windowsInputRecord{{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: 'é', control: 0x2}}, "é"},
		{"composed-numlock-off-keypad", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_UP, control: 0x2}, {kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: '«'}}, "«"},
		{"real-alt-arrow-stays-shortcut", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_UP, control: 0x2 | 0x100}}, "\x1b[1;3A"},
		{"composed-surrogate-with-intermediates", []windowsInputRecord{
			{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: 0xd83d},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_MENU, control: 0x2},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_NUMPAD6, char: '6', control: 0x2},
			{kind: 1, down: 0, repeat: 1, virtual: windows.VK_NUMPAD6, char: '6', control: 0x2},
			{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: 0xde00},
		}, "😀"},
		{"ordinary-text-release-stays-ignored", []windowsInputRecord{{kind: 1, down: 0, repeat: 1, virtual: 'E', char: 'é'}}, ""},
		{"composed-ascii-unicode-arrow", []windowsInputRecord{
			{kind: 1, down: 1, repeat: 1, virtual: 'A', char: 'A'},
			{kind: 1, down: 0, repeat: 1, virtual: 'A', char: 'A'},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_MENU, control: 0x2},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_NUMPAD5, char: '5', control: 0x2},
			{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: 0xd83d},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_MENU, control: 0x2},
			{kind: 1, down: 0, repeat: 1, virtual: windows.VK_MENU, char: 0xde00},
			{kind: 1, down: 1, repeat: 1, virtual: windows.VK_UP},
		}, "A😀\x1b[A"},
		{"control-space", []windowsInputRecord{{kind: 1, down: 1, repeat: 1, virtual: windows.VK_SPACE, control: 0x8}}, "\x00"},
		{"ignore-window-and-keyup", []windowsInputRecord{{kind: 4}, {kind: 1, down: 0, repeat: 1, char: 'q'}}, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var keys windowsKeys
			var got []byte
			for _, record := range test.records {
				if keys.feed(record) != nil {
					t.Fatal("valid native key refused")
				}
				one := make([]byte, 1)
				for {
					n := keys.take(one)
					if n == 0 {
						break
					}
					got = append(got, one[:n]...)
				}
			}
			if string(got) != test.expected {
				t.Fatal("native key encoding")
			}
		})
	}
	for _, records := range [][]windowsInputRecord{
		{{kind: 1, down: 1, repeat: 1, char: 0xdc00}},
		{{kind: 1, down: 1, repeat: 1, char: 0xd800}, {kind: 1, down: 1, repeat: 2, char: 0xdc00}},
		{{kind: 1, down: 1, repeat: 1, char: 0xd800}, {kind: 1, down: 1, repeat: 1, char: 'x'}},
		{{kind: 1, down: 1, repeat: 0, char: 'x'}},
	} {
		var keys windowsKeys
		refused := false
		for _, record := range records {
			if keys.feed(record) != nil {
				refused = true
				break
			}
		}
		if !refused {
			t.Fatal("malformed native key admitted")
		}
	}
	info := windows.ConsoleScreenBufferInfo{Size: windows.Coord{X: 120, Y: 500}, Window: windows.SmallRect{Left: 0, Top: 480, Right: 99, Bottom: 499}}
	if r, c, e := windowsViewport(info); e != nil || r != 20 || c != 100 {
		t.Fatal("must measure visible viewport, not scrollback buffer")
	}
	for _, window := range []windows.SmallRect{{Left: -1, Top: 0, Right: 80, Bottom: 20}, {Left: 0, Top: 0, Right: 120, Bottom: 20}, {Left: 0, Top: 30, Right: 80, Bottom: 20}} {
		info.Window = window
		if _, _, e := windowsViewport(info); e == nil {
			t.Fatal("invalid native viewport")
		}
	}
}

func TestOwnerTerminalWindowsRefusesPipeAndFileWithoutGlobalStdioSubstitution(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	if _, _, e = duplicateConsoleFile(r); e == nil {
		t.Fatal("pipe pretended to be console")
	}
	f, e := os.CreateTemp(t.TempDir(), "public-inert")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, _, e = duplicateConsoleFile(f); e == nil {
		t.Fatal("file pretended to be console")
	}
	if _, e = w.Write([]byte("retained")); e != nil {
		t.Fatal("borrowed pipe closed")
	}
	got := make([]byte, len("retained"))
	if _, e = r.Read(got); e != nil || !bytes.Equal(got, []byte("retained")) {
		t.Fatal("borrowed pipe altered")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if matched, e := writeConsoleJoined(ctx, 0, utf16.Encode([]rune("inert"))); e == nil || matched {
		t.Fatal("already cancelled write started")
	}
}
