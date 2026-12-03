//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const finiteAuthorityPrefix = "ANV_REVIEWED_FINITE_STDIN_EOF\n"
const finiteAuthorityPayloadBytes = 16384

// Test-only owner publication pacing. Direct owned files prevent Cmd copiers
// from draining stdout before the mutation. N > capacity + consumed prefix is
// necessary: merely N > capacity does not keep publication blocked after a read.
func runFiniteAuthorityPublication(ctx context.Context, child *exec.Cmd, mutate func() error) (stdout, stderr []byte, proof map[string]any, runErr error) {
	outR, outW, e := os.Pipe()
	if e != nil {
		return nil, nil, nil, e
	}
	defer outR.Close()
	defer outW.Close()
	errR, errW, e := os.Pipe()
	if e != nil {
		return nil, nil, nil, e
	}
	defer errR.Close()
	defer errW.Close()
	capacity, e := unix.FcntlInt(outW.Fd(), unix.F_SETPIPE_SZ, 4096)
	observed, readErr := unix.FcntlInt(outW.Fd(), unix.F_GETPIPE_SZ, 0)
	if e != nil || readErr != nil || capacity != 4096 || observed != capacity || finiteAuthorityPayloadBytes <= capacity+len(finiteAuthorityPrefix) {
		return nil, nil, nil, fmt.Errorf("finite authority pipe capacity refused")
	}
	child.Stdout, child.Stderr = outW, errW
	child.WaitDelay = 0
	if e = child.Start(); e != nil {
		return nil, nil, nil, e
	}
	// On any failed pacing/mutation/read, kill only this fixture-owned child.
	// Such a path can never qualify, even if its later wait returns an ExitError.
	qualified := false
	defer func() {
		if !qualified {
			_ = child.Process.Kill()
		}
	}()
	if e = outW.Close(); e != nil {
		_ = child.Process.Kill()
		_ = child.Wait()
		return nil, nil, nil, e
	}
	if e = errW.Close(); e != nil {
		_ = child.Process.Kill()
		_ = child.Wait()
		return nil, nil, nil, e
	}
	stop := context.AfterFunc(ctx, func() { _ = outR.Close(); _ = errR.Close() })
	defer stop()
	type capture struct {
		data []byte
		err  error
	}
	readBounded := func(f *os.File) capture {
		b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		if len(b) > 1<<20 {
			e = fmt.Errorf("finite authority output bound")
		}
		return capture{b, e} // accepted lengths are below limit, requiring real EOF
	}
	errDone := make(chan capture, 1)
	go func() { errDone <- readBounded(errR) }()
	prefix := make([]byte, len(finiteAuthorityPrefix))
	_, e = io.ReadFull(outR, prefix)
	if e == nil && !bytes.Equal(prefix, []byte(finiteAuthorityPrefix)) {
		e = fmt.Errorf("finite authority prefix refused")
	}
	if e == nil {
		e = ctx.Err()
	}
	if e == nil {
		e = mutate()
	} // no other stdout reader exists until this returns
	if e != nil {
		_ = child.Process.Kill()
	}
	rest := readBounded(outR)
	if rest.err != nil {
		_ = child.Process.Kill()
	}
	runErr = child.Wait()
	errCapture := <-errDone
	stdout, stderr = append(prefix, rest.data...), errCapture.data
	if e != nil {
		return stdout, stderr, nil, e
	}
	if rest.err != nil {
		return stdout, stderr, nil, rest.err
	}
	if errCapture.err != nil {
		return stdout, stderr, nil, errCapture.err
	}
	if ctx.Err() != nil {
		return stdout, stderr, nil, ctx.Err()
	}
	if len(stdout) < finiteAuthorityPayloadBytes || len(stdout) > 1<<20 || len(stdout)+len(stderr) > 1<<20 {
		return stdout, stderr, nil, fmt.Errorf("finite authority complete output refused")
	}
	qualified = true
	proof = map[string]any{"pipe_capacity_bytes": capacity, "consumed_prefix_bytes": len(prefix), "minimum_stdout_bytes": finiteAuthorityPayloadBytes, "no_stdout_drain_before_mutation": true, "owner_stdout_eof": true, "owner_stderr_eof": true, "joined_without_force": true}
	return stdout, stderr, proof, runErr
}

func TestPodmanFiniteAuthorityPublicationChild(t *testing.T) {
	mode := os.Getenv("ANV_FINITE_AUTHORITY_CONTROL")
	if mode == "" {
		return
	}
	path := os.Getenv("ANV_FINITE_AUTHORITY_MUTATION")
	payload := finiteAuthorityPrefix + strings.Repeat("A", finiteAuthorityPayloadBytes)
	if mode == "wrong-prefix" {
		payload = "wrong" + payload[5:]
	}
	if mode == "short" {
		payload = finiteAuthorityPrefix
	}
	if mode == "early-exit" {
		os.Exit(1)
	}
	if mode == "held-writer" {
		hold := exec.Command("/bin/sh", "-c", "sleep 2")
		hold.Stdout = os.Stdout
		if hold.Start() != nil {
			os.Exit(9)
		}
	}
	if n, e := os.Stdout.WriteString(payload); e != nil || n != len(payload) {
		os.Exit(8)
	}
	changed, e := os.ReadFile(path)
	if mode == "unchanged-control" && e == nil && string(changed) == "before" {
		_, _ = os.Stderr.WriteString("unchanged-publication-completed\n")
		os.Exit(0)
	}
	if e != nil || string(changed) != "after" {
		os.Exit(7)
	}
	if _, e = os.Stderr.WriteString("mutation-before-publication-completed\n"); e != nil {
		os.Exit(6)
	}
	os.Exit(1)
}

func TestPodmanFiniteAuthorityPublicationControls(t *testing.T) {
	for _, mode := range []string{"valid", "wrong-prefix", "short", "failed-mutation", "early-exit", "held-writer", "unchanged-control"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "authority")
			if os.WriteFile(path, []byte("before"), 0600) != nil {
				t.Fatal("fixture")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if mode == "held-writer" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 250*time.Millisecond)
			}
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPodmanFiniteAuthorityPublicationChild$")
			child.Env = append(os.Environ(), "ANV_FINITE_AUTHORITY_CONTROL="+mode, "ANV_FINITE_AUTHORITY_MUTATION="+path)
			mutated := false
			out, errOut, proof, e := runFiniteAuthorityPublication(ctx, child, func() error {
				if mode == "failed-mutation" {
					return Err
				}
				if mode == "unchanged-control" {
					return nil
				}
				mutated = true
				return os.WriteFile(path, []byte("after"), 0600)
			})
			if mode == "valid" {
				exit, ok := e.(*exec.ExitError)
				if !ok || exit.ExitCode() != 1 || !mutated || proof == nil || len(out) != len(finiteAuthorityPrefix)+finiteAuthorityPayloadBytes || string(errOut) != "mutation-before-publication-completed\n" {
					t.Fatal("real pipe mutation ordering/EOF", e, proof)
				}
			} else if mode == "unchanged-control" {
				// A genuine zero-exit no-mutation positive uses the same pipe.
				if e != nil || proof == nil || mutated || string(errOut) != "unchanged-publication-completed\n" {
					t.Fatal("unchanged positive control", e)
				}
			} else if proof != nil || e == nil {
				t.Fatal("failed control qualified", mode, e, proof)
			}
		})
	}
}
