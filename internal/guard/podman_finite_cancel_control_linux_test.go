//go:build linux

package guard

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPodmanFiniteCancelPacingDoesNotAcquireOwnerLease(t *testing.T) {
	dir, j := newV2Fixture(t)
	binding, observed, complete, e := finiteCancelPacingPrefix(dir)
	if e != nil || !complete || binding != j.intent.Binding || observed.phase != "intent" || !j.current() {
		t.Fatal("read-only active-prefix pacing failed", e)
	}
	if other, e := loadV2Journal(dir, binding); e == nil {
		other.close()
		t.Fatal("pacing released or bypassed the active owner lease")
	}
}

func TestPodmanFiniteCancelPacingMalformedState(t *testing.T) {
	for _, mode := range []string{"partial", "symlink", "fifo", "hardlink", "permissions", "poison"} {
		t.Run(mode, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			name := filepath.Join(dir, j.recordName(0))
			switch mode {
			case "partial":
				if os.WriteFile(name, []byte("{"), 0600) != nil {
					t.Fatal("partial fixture")
				}
			case "symlink", "fifo":
				if os.Remove(name) != nil {
					t.Fatal("replace fixture")
				}
				if mode == "symlink" {
					if os.Symlink(".anv-runtime-state", name) != nil {
						t.Fatal("symlink fixture")
					}
				} else if syscall.Mkfifo(name, 0600) != nil {
					t.Fatal("fifo fixture")
				}
			case "hardlink":
				if os.Link(name, filepath.Join(dir, "unselected-alias")) != nil {
					t.Fatal("hardlink fixture")
				}
			case "permissions":
				if os.Chmod(name, 0644) != nil {
					t.Fatal("permissions fixture")
				}
			case "poison":
				if os.WriteFile(filepath.Join(dir, j.intent.Binding.Transaction+".podman-v2.poison"), []byte("synthetic"), 0600) != nil {
					t.Fatal("poison fixture")
				}
			}
			_, _, complete, e := finiteCancelPacingPrefix(dir)
			if complete || mode != "partial" && e == nil {
				t.Fatal("malformed live state became a readiness prefix", complete, e)
			}
		})
	}
}
