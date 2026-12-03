package nativeapp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestNativeApplicationStageClosedDiagnostics(t *testing.T) {
	base := filepath.Join(t.TempDir(), "owner")
	if securefs.MkdirPrivate(base) != nil {
		t.Fatal("private fixture")
	}
	source := filepath.Join(base, "private-marker-never-rendered")
	f, e := securefs.OpenFile(source, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write([]byte("private image payload never rendered")); e != nil {
		t.Fatal(e)
	}
	if f.Close() != nil {
		t.Fatal("source close")
	}
	manifest, e := Stage(source, filepath.Join(base, "bundle"))
	if !errors.Is(e, Err) || e.Error() != Err.Error()+": source image policy" || manifest != (Manifest{}) {
		t.Fatal("closed stage/error/result changed", e)
	}
	for _, value := range []string{source, base, "private-marker", "private image payload"} {
		if strings.Contains(e.Error(), value) {
			t.Fatal("private input rendered")
		}
	}
	if _, e := os.Lstat(filepath.Join(base, "bundle")); !os.IsNotExist(e) {
		t.Fatal("diagnostic changed pre-output refusal")
	}
}
