package ownerterminal

import (
	"bytes"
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
