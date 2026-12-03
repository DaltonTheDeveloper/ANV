//go:build linux

package guard

import (
	"bytes"
	"context"
	"errors"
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
	if mode == "finite-held-stdout" {
		binary, _ := os.Executable()
		holder := exec.Command(binary, "-test.run=^TestPodmanOwnedSignalSyntheticChild$", "-test.count=1")
		holder.Env = []string{"ANV_UNIT_SIGNAL_CHILD=stderr-holder", "ANV_UNIT_SIGNAL_ROOT=" + root, "GORACE=atexit_sleep_ms=0"}
		holder.Stdout = os.Stdout
		if holder.Start() != nil || holder.Process.Release() != nil {
			t.Fatal("owned self-expiring stdout holder")
		}
	}
	if os.WriteFile(filepath.Join(root, "ready"), []byte("ready"), 0600) != nil {
		t.Fatal("synthetic readiness")
	}
	if mode == "detach-action" {
		for {
			if _, e := os.Stat(filepath.Join(root, "detach-delivered")); e == nil {
				os.Exit(1)
			}
			select {
			case <-ctx.Done():
				os.Exit(42)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	if mode == "finite-stdout-leak" {
		os.Stdout.WriteString("synthetic forbidden output\n")
	}
	<-ctx.Done()
	if mode == "held-stderr" || mode == "finite-empty" || mode == "finite-stdout-leak" || mode == "finite-held-stdout" {
		os.Exit(1)
	}
}

func TestPodmanFiniteOwnedSignalOutputControl(t *testing.T) {
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"finite-empty", "finite-stdout-leak", "finite-held-stdout"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			control := filepath.Join(base, "owner-control")
			if os.Chmod(base, 0700) != nil || os.WriteFile(control, nil, 0600) != nil {
				t.Fatal("private finite control")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestPodmanOwnedSignalSyntheticChild$", "-test.count=1")
			child.Env = []string{"ANV_UNIT_SIGNAL_CHILD=" + mode, "ANV_UNIT_SIGNAL_ROOT=" + base, "GORACE=atexit_sleep_ms=0"}
			writerDone := make(chan struct{})
			go func() {
				defer close(writerDone)
				for ctx.Err() == nil {
					if _, e := os.Stat(filepath.Join(base, "ready")); e == nil {
						os.WriteFile(control, []byte("cancel-sigterm\n"), 0600)
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()
			joinBound := 2 * time.Second
			if mode == "finite-held-stdout" {
				joinBound = 50 * time.Millisecond
				child.WaitDelay = time.Millisecond // collector must disable this
			}
			var stderr, stdout bytes.Buffer
			receipt, e := runOwnedPodmanFiniteRefusal(ctx, child, base, &stderr, &stdout, joinBound)
			<-writerDone
			if mode == "finite-empty" {
				var status *exec.ExitError
				if !errors.As(e, &status) || status.ExitCode() != 1 || stdout.Len() != 0 || stderr.Len() != 0 || receipt["owner_stdout_eof"] != true || receipt["owner_stderr_eof"] != true || receipt["joined_without_force"] != true || receipt["signal_dispatched"] != true {
					t.Fatal("finite genuine empty EOF/join lost", receipt, e)
				}
			} else if e == nil || receipt["owner_stdout_eof"] == true || receipt["joined_without_force"] == true {
				t.Fatal("stdout leak/held writer acquired successful receipt", receipt, e)
			}
			if mode == "finite-stdout-leak" && stdout.Len() == 0 {
				t.Fatal("leak refusal was vacuous")
			}
			if mode == "finite-held-stdout" {
				for {
					if _, e := os.Stat(filepath.Join(base, "holder-done")); e == nil {
						break
					}
					if ctx.Err() != nil {
						t.Fatal("self-expiring stdout holder did not finish")
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}

func TestPodmanOwnedSignalControl(t *testing.T) {
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"valid", "early-exit", "missing-token", "bad-token", "replaced", "prefilled", "hardlink", "symlink", "fifo", "held-stderr", "detach-action"} {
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
				if mode != "valid" && mode != "bad-token" && mode != "replaced" && mode != "missing-token" && mode != "held-stderr" && mode != "detach-action" {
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
				if mode == "detach-action" {
					token = "detach-input\n"
				}
				if mode == "bad-token" {
					token = "kill-other-pid\n"
				}
				os.WriteFile(control, []byte(token), 0600)
				if mode == "detach-action" {
					time.Sleep(100 * time.Millisecond)
					os.WriteFile(filepath.Join(base, "detach-delivered"), []byte("input"), 0600)
				}
			}()
			joinBound := 2 * time.Second
			if mode == "held-stderr" {
				joinBound = 50 * time.Millisecond
				child.WaitDelay = 20 * time.Millisecond
			}
			var receipt map[string]any
			var err error
			if mode == "detach-action" {
				receipt, err = runOwnedPodmanRefusal(ctx, child, base, new(bytes.Buffer), joinBound, "owner-detach")
			} else {
				receipt, err = signalOwnedPodmanCLI(ctx, child, base, new(bytes.Buffer), joinBound)
			}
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
			if mode == "detach-action" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || receipt["signal_dispatched"] != false || receipt["child_live_before_signal"] != false || receipt["control_accepted"] != true || receipt["child_live_before_control"] != true || receipt["joined_without_force"] != true || receipt["owner_stderr_eof"] != true {
					t.Fatal("detach checker signalled child or lost real EOF", receipt, err)
				}
				return
			}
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
