package guard

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWorkPTYRequiresOwnerTerminal(t *testing.T) {
	regular, e := os.Create(filepath.Join(t.TempDir(), "synthetic-input"))
	if e != nil {
		t.Fatal(e)
	}
	defer regular.Close()
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	for _, input := range []io.Reader{nil, strings.NewReader("synthetic\n"), regular, r} {
		result, e := WorkPTYWithState(context.Background(), "", "sha256:"+strings.Repeat("a", 64), map[string][]byte{"main.go": []byte("synthetic\n")}, []string{"/bin/sh"}, input, io.Discard, io.Discard)
		if e == nil || !reflect.DeepEqual(result, WorkPTYResult{}) {
			t.Fatal("non-terminal produced a PTY result")
		}
	}
}
