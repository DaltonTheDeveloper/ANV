//go:build linux

package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDockerDaemonClosedDiagnosticPreflight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &nativeChangesSession{}
	for _, tc := range []struct {
		ctx  context.Context
		name string
	}{{ctx, "owner context"}, {context.Background(), "pinned prefixes"}} {
		e := s.daemonCurrent(tc.ctx)
		if !errors.Is(e, Err) || errors.Is(e, context.Canceled) || errors.Is(e, errPodmanMutationUnknown) || !strings.HasSuffix(e.Error(), ": "+tc.name) {
			t.Fatal("first failed class changed", e)
		}
	}
}

// This is source-free host-probe coverage, not daemon/service admission. Only
// owned temporary metadata, this process and its own pidfds are used. Passing
// the original compound must still stop at the following held-socket refusal.
func TestReviewedWorkspaceNativeDaemonClosedFailures(t *testing.T) {
	if os.Getenv("ANV_TEST_REVIEWED_IMAGE") == "" {
		t.Skip("actual root fixture is separate from unit/core proof")
	}
	if !nativeChangesSupported() {
		t.Fatal("native root fixture prerequisite")
	}
	graphPath := filepath.Join(t.TempDir(), "graph")
	if os.Mkdir(graphPath, 0700) != nil {
		t.Fatal("synthetic graph setup")
	}
	graph, e := os.Open(graphPath)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := graph.Close(); e != nil {
			t.Error("synthetic graph close", e)
		}
	}()
	proc, e := os.OpenRoot("/proc/self")
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := proc.Close(); e != nil {
			t.Error("synthetic proc close", e)
		}
	}()
	fd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		t.Fatal(e)
	}
	live := os.NewFile(uintptr(fd), "anv-synthetic-own-process")
	liveClosed := false
	defer func() {
		if !liveClosed {
			if e := live.Close(); e != nil {
				t.Error("synthetic pidfd close", e)
			}
		}
	}()
	s := &nativeChangesSession{}
	checkContext := func(ctx context.Context, want string) {
		t.Helper()
		e := s.daemonCurrent(ctx)
		if !errors.Is(e, Err) || errors.Is(e, context.Canceled) || errors.Is(e, errPodmanMutationUnknown) || !strings.HasSuffix(e.Error(), ": "+want) {
			t.Fatal("closed class/first failure", want, e)
		}
	}
	check := func(want string) { t.Helper(); checkContext(context.Background(), want) }
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	checkContext(cancelled, "owner context")
	check("pinned prefixes")
	s.graph = graph
	check("original proc handle")
	s.daemon = proc
	check("daemon process probe")
	s.daemonPIDFD = live
	check("socket peer process probe")
	s.socketPIDFD = live
	check("observer namespace mapping") // absent numeric peer; no probe bypass
	s.daemonPID = os.Getpid()
	check("reviewed workspace retained socket custody")
	// A closed owned pidfd is a genuine failed process probe, with the later
	// socket/mapping checks still ineligible even when those inputs are valid.
	closeErr := live.Close()
	liveClosed = true
	if closeErr != nil {
		t.Fatal("synthetic pidfd close")
	}
	check("daemon process probe")
	t.Log("native_source_free_daemon_first_failure_controls=true; no daemon or workspace admission")
}
