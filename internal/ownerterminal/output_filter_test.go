package ownerterminal

import (
	"bytes"
	"strings"
	"testing"
)

func TestDiagnosticOutputFilterDelegatesExactStreamingSemantics(t *testing.T) {
	f := NewOutputFilter()
	first, e := f.Feed([]byte("safe\x1b["))
	if e != nil || string(first) != "safe" {
		t.Fatal("partial escape escaped or safe text changed")
	}
	second, e := f.Feed([]byte("31mred\x1b[0m"))
	if e != nil || !bytes.Equal(second, []byte("\x1b[31mred\x1b[0m")) || f.Finish() != nil {
		t.Fatal("safe streaming changed")
	}
	if _, e = f.Feed([]byte("after-eof")); e == nil {
		t.Fatal("finished adapter reused")
	}
	bad := NewOutputFilter()
	if _, e = bad.Feed([]byte("\x1b]52;c;?\a")); e == nil || bad.Finish() == nil {
		t.Fatal("query admitted")
	}
	if _, e = bad.Feed([]byte("later")); e == nil {
		t.Fatal("refused adapter reused")
	}
	pending := NewOutputFilter()
	_, _ = pending.Feed([]byte("\x1b["))
	if pending.Finish() == nil {
		t.Fatal("EOF prefix admitted")
	}
	if _, e = pending.Feed([]byte("31m")); e == nil || pending.Finish() == nil {
		t.Fatal("failed EOF adapter reused")
	}
	var absent *OutputFilter
	if _, e = absent.Feed(nil); e == nil || absent.Finish() == nil {
		t.Fatal("nil adapter admitted")
	}
}

func TestDiagnosticFirstRefusalIsClosedStickyAndNeverRetainsToken(t *testing.T) {
	for _, entry := range []struct{ token, class string }{
		{"\x1b[>1u", "kitty-keyboard-push"}, {"\x1b[<u", "kitty-keyboard-pop"},
		{"\x1b[?1h", "application-cursor-mode"}, {"\x1b[?7l", "autowrap-mode"},
		{"\x1b[?12l", "cursor-blink-mode"}, {"\x1b(0", "graphics-charset"},
		{"\x1b[999m", "sgr-parameters-refused"}, {"\x1b[18t", "unknown-csi"},
		{"\x1b]52;c;PRIVATE_PAYLOAD\a", "osc-envelope"},
		{"\x1bPPRIVATE_PAYLOAD\x1b\\", "control-string-envelope"},
		{"\x9b", "raw-c1-byte"}, {"\u009b", "unicode-c1-control"},
		{"\xff", "invalid-utf8"}, {"\x00", "c0-or-delete-control"},
	} {
		f := NewOutputFilter()
		if out, e := f.Feed([]byte(entry.token)); e == nil || out != nil || f.RefusalClass() != entry.class {
			t.Fatalf("closed first refusal mismatch for class %s", entry.class)
		}
		if _, e := f.Feed([]byte("later PRIVATE_PAYLOAD\x1b[>1u")); e == nil || f.Finish() == nil || f.RefusalClass() != entry.class {
			t.Fatal("first diagnostic changed after refusal")
		}
		if len(f.filter.pending) != 0 || strings.Contains(f.RefusalClass(), "PRIVATE") || strings.ContainsRune(f.RefusalClass(), '\x1b') {
			t.Fatal("refusal retained token bytes")
		}
	}
	f := NewOutputFilter()
	if _, e := f.Feed([]byte("\x1b[>")); e == nil || f.RefusalClass() != "unknown-csi" {
		t.Fatal("truncated unknown guessed")
	}
	_, _ = f.Feed([]byte("1u"))
	if f.RefusalClass() != "unknown-csi" {
		t.Fatal("later bytes changed first unknown classification")
	}
	var absent *OutputFilter
	if absent.RefusalClass() != "absent-filter" {
		t.Fatal("absent diagnostic")
	}
}

func TestDiagnosticAllSplitsPreserveStrictDisplayAndEOF(t *testing.T) {
	safe := []byte("safe \u061b\x1b[38;2;120;42;0mcolor\x1b[0m\x1b[?2026h\x1b[2J\x1b[H\x1b[?2026l")
	for split := 0; split <= len(safe); split++ {
		f := NewOutputFilter()
		a, e := f.Feed(safe[:split])
		b, e2 := f.Feed(safe[split:])
		if e != nil || e2 != nil || f.Finish() != nil || f.RefusalClass() != "none" || !bytes.Equal(append(a, b...), safe) {
			t.Fatal("diagnostic changed safe byte/chunk behavior")
		}
	}
	for _, token := range []string{"\x1b[>1u", "\x1b[<u", "\x1b[?1h", "\x1b[?7l", "\x1b(0", "\x1b]52;c;PRIVATE_PAYLOAD\a", "\x1bPtmux;PRIVATE_PAYLOAD\x1b\\", "\u009b", "\xff"} {
		for split := 0; split <= len(token); split++ {
			f := NewOutputFilter()
			a, e1 := f.Feed([]byte(token[:split]))
			b, e2 := f.Feed([]byte(token[split:]))
			if e1 == nil && e2 == nil || len(a)+len(b) != 0 || f.Finish() == nil || f.RefusalClass() == "none" {
				t.Fatal("diagnostic changed unsafe split admission")
			}
		}
	}
	f := NewOutputFilter()
	_, _ = f.Feed([]byte("\x1b["))
	if f.RefusalClass() != "none" || f.Finish() == nil || f.RefusalClass() != "incomplete-output" {
		t.Fatal("EOF diagnostic changed stream")
	}
	for _, entry := range []struct {
		p     []byte
		class string
	}{
		{bytes.Repeat([]byte{'x'}, 65537), "input-bound"},
		{append([]byte("\x1b["), bytes.Repeat([]byte{'0'}, 128)...), "escape-bound"},
	} {
		f := NewOutputFilter()
		if _, e := f.Feed(entry.p); e == nil || f.RefusalClass() != entry.class {
			t.Fatal("bounded diagnostic mismatch")
		}
	}
}
