package main

import (
	"context"
	"io"
	"os"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
)

func runRemoteWork(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if ctx.Err() != nil || len(args) < 2 {
		return remotework.Err
	}
	switch args[0] {
	case "remote-describe":
		if len(args) != 2 || args[1] != "/etc/anv/remote-worker.json" {
			return remotework.Err
		}
		data, e := remotework.Describe(ctx, args[1])
		if e != nil {
			return e
		}
		n, e := out.Write(data)
		if e == nil && n != len(data) {
			return io.ErrShortWrite
		}
		if e == nil && ctx.Err() != nil {
			return remotework.Err
		}
		return e
	case "remote-profile":
		if len(args) != 8 {
			return remotework.Err
		}
		digest, e := remotework.CreateProfile(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7])
		if e != nil {
			return e
		}
		message := "remote profile digest: " + digest + "\n"
		n, e := io.WriteString(out, message)
		if e == nil && n != len(message) {
			return io.ErrShortWrite
		}
		if e == nil && ctx.Err() != nil {
			return remotework.Err
		}
		return e
	case "remote-keygen":
		if len(args) != 2 {
			return remotework.Err
		}
		public, e := remotework.Keygen(args[1])
		if e != nil {
			return e
		}
		n, e := io.WriteString(out, public)
		if e == nil && n != len(public) {
			return io.ErrShortWrite
		}
		if e == nil && ctx.Err() != nil {
			return remotework.Err
		}
		return e
	case "remote-worker":
		if len(args) != 2 || args[1] != "/etc/anv/remote-worker.json" {
			return remotework.Err
		}
		return remotework.Serve(ctx, args[1], in, out)
	case "remote-check":
		if len(args) != 4 {
			return remotework.Err
		}
		if _, e := remotework.Run(ctx, args[1], args[2], args[3], nil, nil, nil); e != nil {
			return e
		}
		const message = "source-free remote Linux worker check passed; VM/WSL2/PTY/online/full-platform acceptance remains separate\n"
		n, e := io.WriteString(out, message)
		if e == nil && n != len(message) {
			return io.ErrShortWrite
		}
		if e == nil && ctx.Err() != nil {
			return remotework.Err
		}
		return e
	case "remote-work":
		if len(args) < 4 || !validRemoteWorkArgs(args) {
			return remotework.Err
		}
		var completed remotework.Completed
		return runWorkChangesUsingFinal(ctx, args[3:], nil, out, "", invokeRemoteChangesWork(args[1], args[2], &completed), func() error {
			if ctx.Err() != nil || !completed.Current() {
				return remotework.Err
			}
			return nil
		})
	}
	return remotework.Err
}

func validRemoteWorkArgs(args []string) bool {
	return len(args) >= 4 && args[0] == "remote-work" && ownerWorkPath(args[1]) && canonicalWorkDigest(args[2]) && args[3] == "project-work-changes" && validOwnerWorkArgs(args[3:])
}

func invokeRemoteChangesWork(profile, expected string, completed *remotework.Completed) changesWorkRunner {
	return func(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, _ io.Reader, out io.Writer, pty bool) (map[string][]byte, *int, error) {
		if state != "" || pty {
			return nil, nil, remotework.Err
		}
		r, e := remotework.Run(ctx, profile, expected, image, files, candidates, argv)
		if e != nil {
			return nil, nil, e
		}
		// Reuse exactly the existing bounded finite output publication contract;
		// this conversion grants no Podman backend or cleanup authority.
		files, status, e := publishPodmanFiniteOutput(ctx, out, os.Stderr, guard.PodmanFiniteWorkResult{Files: r.Files, Stdout: r.Stdout, Stderr: r.Stderr, ExitCode: r.ExitCode})
		if e != nil {
			return nil, nil, e
		}
		if !r.Current() {
			return nil, nil, remotework.Err
		}
		if completed == nil {
			return nil, nil, remotework.Err
		}
		*completed = r
		return files, status, nil
	}
}
