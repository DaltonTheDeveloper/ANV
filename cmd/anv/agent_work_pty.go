package main

import (
	"bytes"
	"context"
	"io"
	"os"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/ownerterminal"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

const onlineAgentPTYProfileKind = "anv-online-codex-pty-profile-1"
const codexAgentPTYEntrypoint = "/usr/local/libexec/anv-codex-agent-pty"

// Interactive profiles have their own domain. A finite profile or saved finite
// command cannot silently acquire owner-terminal access.
func runOnlineAgentPTYProfile(ctx context.Context, args []string, out io.Writer) error {
	return runOnlineAgentProfileForKind(ctx, args, out, "agent-profile-pty", onlineAgentPTYProfileKind)
}

type onlineAgentPTYOperations struct {
	open    func() (ownerterminal.Session, error)
	remote  func(context.Context, string, map[string][]byte, []string, []string, guard.OnlinePolicy, func() (guard.LimitedProviderAuth, error), ownerterminal.Session) (map[string][]byte, *int, error)
	current func() bool
}

func runRemoteOnlineAgentPTYWork(ctx context.Context, args []string, in io.Reader, out io.Writer, remoteProfile, remoteDigest string) error {
	if len(args) != 11 || !onlineAgentPath(remoteProfile) || !canonicalWorkDigest(remoteDigest) || pathWithinOnlineSnapshot(args[5], remoteProfile) {
		return stage.Err
	}
	var completed remotework.CompletedPTY
	ops := onlineAgentPTYOperations{
		open: func() (ownerterminal.Session, error) {
			// A public invocation owns its real foreground terminal, never an
			// alternate Reader/Writer supplied by a finite saved command.
			if in != os.Stdin || out != os.Stdout {
				return nil, ownerterminal.Err
			}
			return ownerterminal.Open()
		},
		current: func() bool { return completed.Current() },
	}
	ops.remote = func(c context.Context, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error), terminal ownerterminal.Session) (map[string][]byte, *int, error) {
		r, e := remotework.RunAgentPTY(c, remoteProfile, remoteDigest, image, files, candidates, argv, policy, readAuth, terminal)
		if e != nil {
			return nil, nil, e
		}
		completed = r
		return r.Files, r.GuestExitStatus, nil
	}
	return runOnlineAgentPTYWorkUsing(ctx, args, out, ops)
}

func runOnlineAgentPTYWorkUsing(ctx context.Context, args []string, out io.Writer, ops onlineAgentPTYOperations) error {
	if ctx.Err() != nil || len(args) != 11 || args[0] != "agent-work-pty" || args[3] != "project-work-changes-pty" ||
		!onlineAgentPath(args[1]) || !canonicalWorkDigest(args[2]) || ops.open == nil || ops.remote == nil || ops.current == nil {
		return stage.Err
	}
	workArgs := append(append([]string{}, args[3:]...), codexAgentPTYEntrypoint, "--task", "public-task-placeholder")
	if !validOwnerWorkArgs(workArgs) {
		return stage.Err
	}
	profileFile, e := readOnlineAgentFile(args[1], 65536)
	if e != nil {
		return e
	}
	defer clear(profileFile.raw)
	p, e := decodeOnlineAgentProfileForKind(profileFile.raw, args[2], onlineAgentPTYProfileKind)
	if e != nil || p.Image != args[7] {
		return stage.Err
	}
	for _, name := range []string{args[1], p.AuthFile, p.PolicyFile} {
		if pathWithinOnlineSnapshot(args[5], name) {
			return stage.Err
		}
	}
	policy, policyFile, e := readOnlineAgentPolicy(p)
	if e != nil {
		return e
	}
	defer clear(policyFile.raw)
	var auth onlineAgentFile
	defer func() { clear(auth.raw) }()
	authRead, authInvalid, terminalFinished := false, false, false
	workArgs[len(workArgs)-1] = p.Task
	adapter := func(c context.Context, state, image string, files map[string][]byte, candidates, argv []string, _ io.Reader, _ io.Writer, pty bool) (edited map[string][]byte, status *int, err error) {
		if !pty || state != "" || image != p.Image || len(argv) != 3 || argv[0] != codexAgentPTYEntrypoint || argv[1] != "--task" || argv[2] != p.Task ||
			!profileFile.current(65536) || !policyFile.current(65536) {
			return nil, nil, guard.Err
		}
		terminal, e := ops.open()
		if e != nil {
			return nil, nil, e
		}
		if terminal == nil {
			return nil, nil, guard.Err
		}
		// The transport cancels and joins its I/O before returning. Restoration
		// and owned-handle closure must succeed before Files leave this adapter.
		defer func() {
			if terminal.Finish() != nil {
				edited, status = nil, nil
				if err == nil {
					err = guard.Err
				}
				return
			}
			terminalFinished = true
		}()
		readAuth := func() (guard.LimitedProviderAuth, error) {
			if authRead || c.Err() != nil || !profileFile.current(65536) || !policyFile.current(65536) {
				authInvalid = true
				return guard.LimitedProviderAuth{}, guard.Err
			}
			authRead = true
			var e error
			auth, e = readOnlineAgentAuth(p)
			if e != nil {
				authInvalid = true
				return guard.LimitedProviderAuth{}, e
			}
			for _, data := range files {
				if bytes.Contains(data, auth.raw) {
					authInvalid = true
					return guard.LimitedProviderAuth{}, guard.Err
				}
			}
			return guard.LimitedProviderAuth{Purpose: separateAgentAuthPurpose, Provider: "openai-codex", Token: append([]byte{}, auth.raw...)}, nil
		}
		edited, status, e = ops.remote(c, image, files, candidates, argv, policy, readAuth, terminal)
		if e != nil {
			return nil, nil, e
		}
		// Docker's attached terminal does not verify guest status. A remote
		// status claim cannot turn this session into verified finite execution.
		if status != nil || !authRead || authInvalid || len(auth.raw) == 0 {
			return nil, nil, guard.Err
		}
		for _, data := range edited {
			if bytes.Contains(data, auth.raw) {
				return nil, nil, guard.Err
			}
		}
		return edited, nil, nil
	}
	final := func() error {
		if ctx.Err() != nil || !terminalFinished || !authRead || authInvalid || !profileFile.current(65536) || !policyFile.current(65536) || !auth.current(16384) || !ops.current() {
			return guard.Err
		}
		return nil
	}
	// This is the existing signed selection/change-plan/final patch pipeline.
	// It cannot publish a patch until terminal Finish and every final fence pass.
	return runWorkChangesUsingFinal(ctx, workArgs, nil, out, "", adapter, final)
}
