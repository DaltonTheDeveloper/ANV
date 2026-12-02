package guard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestV2JournalNativeProcessDeathLease(t *testing.T) {
	if os.Getenv("ANV_V2_PRIVATE_TEST_HELPER") == "1" {
		j, e := createV2Journal(os.Getenv("ANV_V2_PRIVATE_TEST_STATE"), v2TestBinding())
		if e != nil {
			t.Fatal(e)
		}
		defer j.close()
		if j.append("volume-start", "", nil) != nil {
			t.Fatal("started publication")
		}
		fmt.Println("v2-private-lease-ready")
		if _, e := bufio.NewReader(os.Stdin).ReadByte(); e != nil {
			t.Fatal("helper input closed unexpectedly")
		}
		return
	}
	dir := filepath.Join(t.TempDir(), "state")
	if InitRuntimeState(dir) != nil {
		t.Fatal("fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV2JournalNativeProcessDeathLease$")
	cmd.Env = []string{"ANV_V2_PRIVATE_TEST_HELPER=1", "ANV_V2_PRIVATE_TEST_STATE=" + dir}
	for _, name := range []string{"PATH", "SystemRoot", "TEMP", "TMP"} {
		if value := os.Getenv(name); value != "" {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if cmd.Start() != nil {
		t.Fatal("helper start")
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	line, e := bufio.NewReader(out).ReadString('\n')
	if e != nil || line != "v2-private-lease-ready\n" {
		t.Fatal("helper readiness", line, e)
	}
	if j, e := loadV2Journal(dir, v2TestBinding()); e == nil {
		j.close()
		t.Fatal("active native lease ignored")
	}
	if cmd.Process.Kill() != nil {
		t.Fatal("helper kill")
	}
	cmd.Wait()
	j, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal("native death did not release lease", e)
	}
	defer j.close()
	if !j.recovered || j.state.phase != "volume-start" {
		t.Fatal("death cleared unknown allocation")
	}
	if j.append("volume-ack", "", nil) == nil {
		t.Fatal("recovered unknown allocation promoted")
	}
}

func TestV2JournalNativeReplacementAndTailLimits(t *testing.T) {
	for _, kind := range []string{"root", "copied-root", "marker", "lease", "tail"} {
		t.Run(kind, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Live(t, j)
			if kind == "copied-root" {
				j.close()
				copyDir := dir + "-copy"
				if InitRuntimeState(copyDir) != nil {
					t.Fatal("copied-root fixture")
				}
				root, e := os.OpenRoot(copyDir)
				if e != nil {
					t.Fatal(e)
				}
				defer root.Close()
				id, e := securefs.RootIdentity(root)
				if e != nil || id == j.intent.Root {
					t.Fatal("native root replacement not observed")
				}
				entries, e := os.ReadDir(dir)
				if e != nil {
					t.Fatal(e)
				}
				for _, entry := range entries {
					if entry.Name() == ".anv-runtime-state" {
						continue
					}
					raw, e := os.ReadFile(filepath.Join(dir, entry.Name()))
					if e != nil {
						t.Fatal(e)
					}
					f, e := securefs.OpenRootFile(root, entry.Name(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
					if e != nil {
						t.Fatal(e)
					}
					_, writeErr := f.Write(raw)
					closeErr := f.Close()
					if writeErr != nil || closeErr != nil {
						t.Fatal("copy fixture write", writeErr, closeErr)
					}
				}
				if loaded, e := loadV2Journal(copyDir, v2TestBinding()); e == nil {
					loaded.close()
					t.Fatal("copied native root granted cleanup view")
				}
				return
			}
			if kind == "tail" {
				v2Emit(t, j, "exec-begin", "exec-ack")
				n := len(j.records)
				j.close()
				for _, index := range []int{n - 1, n - 2} {
					if os.Remove(filepath.Join(dir, j.recordName(index))) != nil {
						t.Fatal("tail loss fixture")
					}
				}
				loaded, e := loadV2Journal(dir, v2TestBinding())
				if e != nil {
					t.Fatal("consistent shorter prefix", e)
				}
				defer loaded.close()
				if loaded.append("exec-begin", "", nil) == nil {
					t.Fatal("tail deletion permitted resumed Work")
				}
				v2Emit(t, loaded, "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done")
				return
			}
			if kind == "root" {
				renameErr := os.Rename(dir, dir+"-retained")
				if renameErr != nil {
					// Windows can prohibit renaming a live opened root. Qualify
					// that protection, retain the unchanged object, and separately
					// require copied-root identity refusal on every native target.
					if runtime.GOOS != "windows" || (!errors.Is(renameErr, syscall.Errno(5)) && !errors.Is(renameErr, syscall.Errno(32))) {
						t.Fatal("native root rename", renameErr)
					}
					if _, e := os.Lstat(dir + "-retained"); !os.IsNotExist(e) || !j.current() {
						t.Fatal("blocked rename changed native custody", e)
					}
					j.close()
					if e := os.Rename(dir, dir+"-retained"); e != nil {
						t.Fatal("quiescent owner rename did not succeed", e)
					}
					t.Logf("synthetic-live-root rename_blocked=true unchanged_custody=true quiescent_rename_succeeded=true error=%v", renameErr)
					return
				}
				if e := InitRuntimeState(dir); e != nil {
					t.Fatal("fresh replacement root initialization", e)
				}
			} else {
				name := ".anv-runtime-state"
				expected := j.intent.Marker
				raw := []byte("ANV-RUNTIME-STATE-1")
				if kind == "lease" {
					name = j.leaseName()
					expected = j.intent.Lease
					raw = nil
				}
				if os.Rename(filepath.Join(dir, name), filepath.Join(dir, "retained-"+kind)) != nil {
					t.Fatal("native replacement fixture")
				}
				root, e := os.OpenRoot(dir)
				if e != nil {
					t.Fatal(e)
				}
				f, e := securefs.OpenRootFile(root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if e != nil {
					t.Fatal(e)
				}
				f.Write(raw)
				id, e := securefs.Identity(f)
				f.Close()
				root.Close()
				if e != nil || id == expected {
					t.Fatal("fixture did not observe replacement identity")
				}
			}
			if j.append("exec-begin", "", nil) == nil || !j.poisoned {
				t.Fatal("changed native custody admitted")
			}
		})
	}
}

func TestV2JournalRecordBudgetPreservesExactCleanup(t *testing.T) {
	dir, j := newV2Fixture(t)
	v2Live(t, j)
	for v2BudgetAllows(len(j.records), "exec-begin") {
		v2Emit(t, j, "exec-begin", "exec-ack")
	}
	if j.append("exec-begin", "", nil) == nil || !j.blocked || j.poisoned {
		t.Fatal("capacity did not preserve cleanup-only authority")
	}
	if len(j.records)+5 != v2RecordCount {
		t.Fatal("teardown reserve size")
	}
	j.close()
	loaded, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal(e)
	}
	defer loaded.close()
	v2Emit(t, loaded, "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done")
	if len(loaded.records) != v2RecordCount || !loaded.state.done {
		t.Fatal("bounded modeled teardown failed")
	}
}

func TestV2JournalSharedDirectoryCapacityRefuses(t *testing.T) {
	dir, j := newV2Fixture(t)
	// Marker, common lease and intent initially occupy three entries.
	for n := 0; n < 4093; n++ {
		if os.WriteFile(filepath.Join(dir, fmt.Sprintf("unrelated-%04d", n)), nil, 0600) != nil {
			t.Fatal("capacity fixture")
		}
	}
	if !j.current() {
		t.Fatal("4096-entry positive bound")
	}
	if os.WriteFile(filepath.Join(dir, "unrelated-over-bound"), nil, 0600) != nil {
		t.Fatal("capacity fault")
	}
	if j.append("volume-start", "", nil) == nil || !j.poisoned || len(j.records) != 1 {
		t.Fatal("unbounded shared-root scan or state advance")
	}
}

func TestV2JournalPendingKnownCIDIsCleanupOnly(t *testing.T) {
	for _, pending := range [][]string{{"exec-begin"}, {"pause-begin"}, {"pause-begin", "pause-ack", "unpause-begin"}, {"container-remove-begin"}} {
		t.Run(pending[len(pending)-1], func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Live(t, j)
			v2Emit(t, j, pending...)
			j.close()
			loaded, e := loadV2Journal(dir, v2TestBinding())
			if e != nil {
				t.Fatal(e)
			}
			defer loaded.close()
			if loaded.append("exec-ack", "", nil) == nil || loaded.poisoned {
				t.Fatal("mode refusal lost cleanup capability")
			}
			if !loaded.state.closing {
				v2Emit(t, loaded, "container-remove-begin")
			}
			v2Emit(t, loaded, "container-absent", "volume-remove-begin", "volume-absent", "done")
		})
	}
}
