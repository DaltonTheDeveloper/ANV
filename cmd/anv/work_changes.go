package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func isWorkChanges(command string) bool {
	return command == "work-changes" || command == "work-changes-pty" || command == "project-work-changes" || command == "project-work-changes-pty"
}

// The source-free Podman capability check executes this same reviewed Work
// pipeline. Keep one owner-session budget; earlier parent deadlines still win.
// Provider exchanges, cleanup and unknown-outcome policy have separate bounds.
const reviewedWorkSessionLimit = 30 * time.Minute

type changesWorkRunner func(context.Context, string, string, map[string][]byte, []string, []string, io.Reader, io.Writer, bool) (map[string][]byte, *int, error)

type verifiedPTYExit struct{ status int }

func (e *verifiedPTYExit) Error() string { return guard.ErrAgentExit.Error() }
func (e *verifiedPTYExit) Unwrap() error { return guard.ErrAgentExit }

func invokeChangesWork(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out io.Writer, pty bool) (map[string][]byte, *int, error) {
	if pty {
		result, e := guard.WorkChangesPTYWithState(ctx, state, image, files, candidates, argv, in, out, os.Stderr)
		return result.Files, result.GuestExitStatus, e
	}
	result, e := guard.WorkChangesWithState(ctx, state, image, files, candidates, argv, in, out, os.Stderr)
	return result.Files, &result.ExitCode, e
}

func invokePodmanChangesWork(profile string) changesWorkRunner {
	return func(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out io.Writer, pty bool) (map[string][]byte, *int, error) {
		if state == "" || profile == "" {
			return nil, nil, guard.Err
		}
		if !pty {
			result, e := guard.WorkPodmanChangesWithState(ctx, profile, state, image, files, candidates, argv)
			if e != nil {
				return nil, nil, e
			}
			return publishPodmanFiniteOutput(ctx, out, os.Stderr, result)
		}
		result, e := guard.WorkPodmanChangesPTYWithState(ctx, profile, state, image, files, candidates, argv, in, out)
		if e != nil {
			return nil, nil, e
		}
		if result.GuestExitStatus == nil {
			return nil, nil, guard.Err
		}
		return result.Files, result.GuestExitStatus, nil
	}
}

// This is synchronous owner-side publication after verified normal cleanup.
// A writer may block or publish a prefix before failing; bytes cannot be rolled
// back. Any failure withholds the result/patch, never promising atomic output.
func publishPodmanFiniteOutput(ctx context.Context, out, stderr io.Writer, result guard.PodmanFiniteWorkResult) (map[string][]byte, *int, error) {
	for _, stream := range []struct {
		writer io.Writer
		data   []byte
	}{{out, result.Stdout}, {stderr, result.Stderr}} {
		if e := ctx.Err(); e != nil {
			return nil, nil, e
		}
		if len(stream.data) == 0 {
			continue
		}
		n, e := stream.writer.Write(stream.data)
		if e != nil {
			return nil, nil, e
		}
		if n != len(stream.data) {
			return nil, nil, io.ErrShortWrite
		}
	}
	if e := ctx.Err(); e != nil {
		return nil, nil, e
	}
	return result.Files, &result.ExitCode, nil
}

func runWorkChanges(ctx context.Context, args []string, in io.Reader, out io.Writer, state string) error {
	return runWorkChangesUsing(ctx, args, in, out, state, invokeChangesWork)
}

// The function parameter is a closed host adapter/test seam. CLI selection is
// limited to built-in Docker or explicit Podman, never a plugin/environment hook.
func runWorkChangesUsing(ctx context.Context, args []string, in io.Reader, out io.Writer, state string, work changesWorkRunner) error {
	return runWorkChangesUsingFinal(ctx, args, in, out, state, work, nil)
}

// A remote owner adapter adds its current transport binding at the existing
// final publication boundary. Ordinary Docker/Podman paths keep all checks.
func runWorkChangesUsingFinal(ctx context.Context, args []string, in io.Reader, out io.Writer, state string, work changesWorkRunner, finalCheck func() error) error {
	if ctx.Err() != nil || len(args) == 0 || !isWorkChanges(args[0]) {
		return stage.Err
	}
	project, pty := strings.HasPrefix(args[0], "project-"), strings.HasSuffix(args[0], "-pty")
	minimum := 8
	if project {
		minimum++
	}
	if len(args) < minimum {
		return stage.Err
	}
	load := stage.Load
	var publicPath string
	var public []byte
	if project {
		publicPath = args[1]
		var e error
		public, e = readPlan(publicPath)
		if e != nil || len(public) != ed25519.PublicKeySize {
			return stage.Err
		}
		load = func(snapshot, digest string) (*stage.Snapshot, error) {
			return stage.LoadProjected(snapshot, digest, ed25519.PublicKey(public))
		}
		args = append([]string{args[0]}, args[2:]...)
	}
	parent, e := os.OpenRoot(filepath.Dir(args[6]))
	if e != nil {
		return e
	}
	_, exists := parent.Lstat(filepath.Base(args[6]))
	closeErr := parent.Close()
	if !os.IsNotExist(exists) || closeErr != nil {
		return stage.Err
	}
	baseline, e := load(args[1], args[2])
	if e != nil {
		return e
	}
	raw, e := readPlan(args[4])
	if e != nil {
		return e
	}
	plan, e := baseline.LoadChangePlan(raw, args[5])
	if e != nil {
		return e
	}
	candidates, e := baseline.ChangePaths(plan)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, reviewedWorkSessionLimit)
	defer cancel()
	edited, status, e := work(ctx, state, args[3], baseline.Files(), candidates, args[7:], in, out, pty)
	if e != nil {
		return e
	}
	if status == nil && !pty || status != nil && (*status < 0 || *status >= 125) {
		return guard.Err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if project {
		current, e := readPlan(publicPath)
		if e != nil || !bytes.Equal(current, public) {
			return stage.Err
		}
	}
	baseline, e = load(args[1], args[2])
	if e != nil {
		return e
	}
	raw, e = readPlan(args[4])
	if e != nil {
		return e
	}
	plan, e = baseline.LoadChangePlan(raw, args[5])
	if e != nil {
		return e
	}
	patch, e := baseline.PatchChanges(plan, edited)
	if e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if finalCheck != nil {
		if e := finalCheck(); e != nil {
			return e
		}
		if e := ctx.Err(); e != nil {
			return e
		}
	}
	if e = writeNew(args[6], patch); e != nil {
		return e
	}
	if pty && status == nil {
		_, e = fmt.Fprintln(out, "PTY session ended; reviewed patch exported (guest exit status unverified; text-100644 convention; original modes unverified)")
		return e
	}
	if pty {
		_, e = fmt.Fprintf(out, "PTY session completed; reviewed patch exported (verified agent exit status %d; text-100644 convention; original modes unverified)\n", *status)
	} else {
		_, e = fmt.Fprintf(out, "reviewed patch exported (agent exit status %d; text-100644 convention; original modes unverified)\n", *status)
	}
	if e != nil {
		return e
	}
	if *status != 0 {
		if pty {
			return &verifiedPTYExit{status: *status}
		}
		return guard.ErrAgentExit
	}
	return nil
}
