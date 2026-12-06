//go:build windows

package guard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/windows"
)

func TestV2JournalNativeLockedLeaseMetadata(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-lock-control")
	if InitRuntimeState(dir) != nil {
		t.Fatal("fixture")
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	name := journalTestTX + ".lease"
	f, e := securefs.OpenRootFile(root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if f.Sync() != nil || journalLock(f) != nil {
		t.Fatal("native lock control")
	}
	want, e := securefs.Identity(f)
	if e != nil {
		t.Fatal(e)
	}
	got, e := v2LeaseIdentity(root, name)
	if e != nil || got != want {
		t.Fatal("locked private size/identity check", e)
	}
	other, e := securefs.OpenRootFile(root, name, os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	var b [1]byte
	n, readErr := other.Read(b[:])
	if n != 0 || readErr == nil {
		t.Fatal("empty lease control")
	}
	// Qualify the observed native behavior separately from production metadata
	// validation. Never make a successful metadata gate depend on this read.
	t.Logf("synthetic-empty-lease competing_read_bytes=%d lock_violation=%v error=%v", n, errors.Is(readErr, windows.ERROR_LOCK_VIOLATION), readErr)
}
