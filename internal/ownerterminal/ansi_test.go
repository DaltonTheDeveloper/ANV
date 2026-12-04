package ownerterminal

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

func TestScreenFilterStreamingSafeSubset(t *testing.T) {
	input := []byte("hello 🌍\r\n\t\b\x1b[38;2;20;30;40mcolor\x1b[0m\x1b[2;3H\x1b[2K\x1b[?2004h\x1b[?2026l\x1b[6 q\x1b(B")
	for width := 1; width <= len(input); width++ {
		var f screenFilter
		var displayed []byte
		for start := 0; start < len(input); start += width {
			end := start + width
			if end > len(input) {
				end = len(input)
			}
			out, e := f.feed(input[start:end])
			if e != nil {
				t.Fatalf("width %d: %v", width, e)
			}
			displayed = append(displayed, out...)
		}
		if f.end() != nil || !bytes.Equal(displayed, input) {
			t.Fatalf("changed safe stream width %d", width)
		}
	}
}

func TestScreenFilterRefusesQueryClipboardAndEnvelopesAtEverySplit(t *testing.T) {
	for _, input := range [][]byte{
		[]byte("\x1b]52;c;?\a"), []byte("\x1b]52;c;c2VjcmV0\x1b\\"), []byte("\x1b]0;title\a"),
		[]byte("\x1bP$qm\x1b\\"), []byte("\x1bPtmux;\x1b\x1b]52;c;?\a\x1b\\"),
		[]byte("\x1b_secret\x1b\\"), []byte("\x1b^private\x1b\\"), []byte("\x1bXstring\x1b\\"),
		[]byte("\x1b[6n"), []byte("\x1b[c"), []byte("\x1b[>0c"), []byte("\x1b[20t"), []byte("\x1b[?u"),
		[]byte("\x1b[?1049h"), []byte("\x1b[?1000h"), []byte("\x1b[?1006l"), []byte("\x1bc"),
		{5}, {7}, {0x7f}, {0x9b, '6', 'n'}, []byte("\u009b6n"), []byte("\u009d52;c;?\a"), []byte("\u0090$qm"),
	} {
		for split := 0; split <= len(input); split++ {
			var f screenFilter
			var out []byte
			first, e := f.feed(input[:split])
			out = append(out, first...)
			if e == nil {
				second, more := f.feed(input[split:])
				out = append(out, second...)
				e = more
			}
			if e == nil || len(out) != 0 || f.end() == nil {
				t.Fatalf("unsafe stream admitted at split %d", split)
			}
			if _, e = f.feed([]byte("later")); e == nil {
				t.Fatal("refused filter reused")
			}
		}
	}
}

func TestScreenFilterIncompleteAndBoundsAreRefusals(t *testing.T) {
	for _, input := range [][]byte{{0x1b}, []byte("\x1b[38;2"), {0xf0, 0x9f}, append([]byte("\x1b["), bytes.Repeat([]byte{'1'}, maxSequence)...)} {
		var f screenFilter
		_, e := f.feed(input)
		if e == nil && f.end() == nil {
			t.Fatal("unfinished/bounded sequence accepted")
		}
		if len(f.pending) > maxSequence {
			t.Fatal("unbounded pending bytes")
		}
	}
	var f screenFilter
	if _, e := f.feed(bytes.Repeat([]byte{'x'}, 65537)); e == nil {
		t.Fatal("oversized chunk accepted")
	}
}

type inertNative struct {
	mu                sync.Mutex
	display           []byte
	raw               bool
	finishes          int
	resetFailure      bool
	enrollmentFailure bool
	finishFailure     bool
}

func (n *inertNative) read(ctx context.Context, p []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}
func (n *inertNative) write(ctx context.Context, p []byte) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.enrollmentFailure && string(p) == displayEnrollment() {
		return 0, Err
	}
	if n.resetFailure && string(p) == finishDisplayReset() {
		return 0, Err
	}
	n.display = append(n.display, p...)
	return len(p), nil
}
func (n *inertNative) size() (uint16, uint16, error) { return 24, 80, nil }
func (n *inertNative) enterRaw() error               { n.raw = true; return nil }
func (n *inertNative) finish() error {
	n.finishes++
	n.raw = false
	if n.finishFailure {
		return Err
	}
	return nil
}
func inertSession(n *inertNative) *session {
	life, cancel := context.WithCancel(context.Background())
	return &session{native: n, life: life, cancel: cancel}
}

func TestSessionRefusalAndResetFailureStillRestoreAndClose(t *testing.T) {
	for _, mode := range []string{"unsafe", "pending", "reset-error", "native-error", "safe"} {
		n := &inertNative{resetFailure: mode == "reset-error", finishFailure: mode == "native-error"}
		s := inertSession(n)
		if _, e := s.Write(context.Background(), []byte("before")); e == nil {
			t.Fatal("display before raw")
		}
		if s.EnterRaw() != nil {
			t.Fatal("raw entry")
		}
		input := []byte("safe\x1b[?2026h\x1b[?2004h")
		if mode == "unsafe" {
			input = []byte("\x1b]52;c;?\a")
		}
		if mode == "pending" {
			input = []byte("\x1b[")
		}
		_, _ = s.Write(context.Background(), input)
		e := s.Finish()
		if (e == nil) != (mode == "safe") {
			t.Fatalf("finish mode %s: %v", mode, e)
		}
		if n.finishes != 1 || n.raw {
			t.Fatal("native restoration/close skipped")
		}
		if mode != "reset-error" && !bytes.HasSuffix(n.display, []byte(finishDisplayReset())) {
			t.Fatal("fixed reset omitted")
		}
		if mode == "unsafe" && bytes.Contains(n.display, []byte("52;c")) {
			t.Fatal("unsafe output reached native")
		}
		if !errors.Is(s.Finish(), e) || n.finishes != 1 {
			t.Fatal("finish not sticky/idempotent")
		}
	}
	n := &inertNative{}
	s := inertSession(n)
	if s.Finish() != nil || len(n.display) != 0 || n.finishes != 1 {
		t.Fatal("unentered raw cleanup changed display")
	}
}

func TestPOSIXUTF8EnrollmentPrecedesGuestDisplayAndFailureStillCloses(t *testing.T) {
	if displayEnrollment() == "" {
		t.Skip("Windows wide native output has no byte-decoder enrollment")
	}
	n := &inertNative{}
	s := inertSession(n)
	if s.EnterRaw() != nil || string(n.display) != displayEnrollment() {
		t.Fatal("UTF8 mode not enrolled before guest display")
	}
	// Printable Unicode includes a byte 0x9b. An inherited legacy 8-bit decoder
	// must receive the trusted UTF8 selector before any of these guest bytes.
	guest := []byte("\u061b6n")
	if _, e := s.Write(context.Background(), guest); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(n.display, append([]byte(displayEnrollment()), guest...)) {
		t.Fatal("guest output preceded encoding enrollment")
	}
	if s.Finish() != nil || !bytes.HasSuffix(n.display, []byte(finishDisplayReset())) {
		t.Fatal("reset baseline did not reenroll UTF8")
	}
	n = &inertNative{enrollmentFailure: true}
	s = inertSession(n)
	if s.EnterRaw() == nil {
		t.Fatal("failed enrollment admitted")
	}
	if _, e := s.Write(context.Background(), []byte("unreached")); e == nil {
		t.Fatal("display after failed enrollment")
	}
	if s.Finish() == nil || n.finishes != 1 || n.raw {
		t.Fatal("failed enrollment skipped checked native restoration/close")
	}
}

func TestFinishCancelsOwnedReadBeforeNativeClose(t *testing.T) {
	n := &inertNative{}
	s := inertSession(n)
	if s.EnterRaw() != nil {
		t.Fatal("raw")
	}
	joined := make(chan struct{})
	go func() { defer close(joined); _, _ = s.Read(context.Background(), make([]byte, 1)) }()
	if s.Finish() != nil {
		t.Fatal("finish")
	}
	<-joined
}
