//go:build linux

package guard

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPodmanOwnedSignalSyntheticChild(t *testing.T) {
	mode, root := os.Getenv("ANV_UNIT_SIGNAL_CHILD"), os.Getenv("ANV_UNIT_SIGNAL_ROOT")
	if mode == "" {
		t.Skip("owned synthetic child only")
	}
	if mode == "stderr-holder" {
		time.Sleep(750 * time.Millisecond)
		os.WriteFile(filepath.Join(root, "holder-done"), []byte("done"), 0600)
		return
	}
	if mode == "early-exit" {
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	if mode == "held-stderr" {
		binary, _ := os.Executable()
		holder := exec.Command(binary, "-test.run=^TestPodmanOwnedSignalSyntheticChild$", "-test.count=1")
		holder.Env = []string{"ANV_UNIT_SIGNAL_CHILD=stderr-holder", "ANV_UNIT_SIGNAL_ROOT=" + root, "GORACE=atexit_sleep_ms=0"}
		holder.Stderr = os.Stderr
		if holder.Start() != nil || holder.Process.Release() != nil {
			t.Fatal("owned self-expiring stderr holder")
		}
	}
	if os.WriteFile(filepath.Join(root, "ready"), []byte("ready"), 0600) != nil {
		t.Fatal("synthetic readiness")
	}
	<-ctx.Done()
	if mode == "held-stderr" {
		os.Exit(1)
	}
}

func TestPodmanOwnedSignalControl(t *testing.T) {
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"valid", "early-exit", "missing-token", "bad-token", "replaced", "prefilled", "hardlink", "symlink", "fifo", "held-stderr"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			if os.Chmod(base, 0700) != nil {
				t.Fatal("private fixture")
			}
			control := filepath.Join(base, "owner-control")
			if os.WriteFile(control, nil, 0600) != nil {
				t.Fatal("control fixture")
			}
			if mode == "prefilled" {
				os.WriteFile(control, []byte("cancel-sigterm\n"), 0600)
			}
			if mode == "hardlink" && os.Link(control, filepath.Join(base, "linked")) != nil {
				t.Fatal("link fixture")
			}
			if mode == "symlink" {
				os.Remove(control)
				if os.Symlink("other", control) != nil {
					t.Fatal("symlink fixture")
				}
			}
			if mode == "fifo" {
				os.Remove(control)
				if syscall.Mkfifo(control, 0600) != nil {
					t.Fatal("fifo fixture")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestPodmanOwnedSignalSyntheticChild$", "-test.count=1")
			child.Env = []string{"ANV_UNIT_SIGNAL_CHILD=" + mode, "ANV_UNIT_SIGNAL_ROOT=" + base, "GORACE=atexit_sleep_ms=0"}
			child.WaitDelay = time.Second
			writerDone := make(chan struct{})
			go func() {
				defer close(writerDone)
				if mode != "valid" && mode != "bad-token" && mode != "replaced" && mode != "missing-token" && mode != "held-stderr" {
					return
				}
				for {
					if _, e := os.Stat(filepath.Join(base, "ready")); e == nil {
						break
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
				if mode == "missing-token" {
					cancel()
					return
				}
				if mode == "replaced" {
					p := filepath.Join(base, "replacement")
					os.WriteFile(p, []byte("cancel-sigterm\n"), 0600)
					os.Rename(p, control)
					return
				}
				token := "cancel-sigterm\n"
				if mode == "bad-token" {
					token = "kill-other-pid\n"
				}
				os.WriteFile(control, []byte(token), 0600)
			}()
			joinBound := 2 * time.Second
			if mode == "held-stderr" {
				joinBound = 50 * time.Millisecond
				child.WaitDelay = 20 * time.Millisecond
			}
			receipt, err := signalOwnedPodmanCLI(ctx, child, base, new(bytes.Buffer), joinBound)
			<-writerDone
			if mode == "held-stderr" {
				if err == nil || receipt["signal_dispatched"] != true || receipt["joined_without_force"] == true || receipt["owner_stderr_eof"] == true {
					t.Fatal("exit1/held stderr acquired false EOF/join receipt", receipt, err)
				}
				for {
					if _, e := os.Stat(filepath.Join(base, "holder-done")); e == nil {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal("self-expiring holder did not finish")
					case <-time.After(10 * time.Millisecond):
					}
				}
				cancel()
				return
			}
			cancel()
			if mode == "valid" {
				if err != nil || receipt["signal_dispatched"] != true || receipt["child_live_before_signal"] != true || receipt["joined_without_force"] != true {
					t.Fatal("original live owned child did not acknowledge/join SIGTERM", receipt, err)
				}
			} else if receipt["signal_dispatched"] == true || receipt["joined_without_force"] == true {
				t.Fatal("malformed/missing/early-exit control gained signal receipt", mode, receipt, err)
			}
			if mode == "prefilled" || mode == "hardlink" || mode == "symlink" || mode == "fifo" {
				if child.Process != nil {
					t.Fatal("invalid control started a child")
				}
			}
		})
	}
}
