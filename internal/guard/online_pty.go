package guard

import (
	"bytes"
	"context"
	"io"
	"strings"
	"unicode/utf8"
)

// OnlinePTYResult contains only post-cleanup candidate files. Docker CLI PTY
// completion is session completion, not a verified guest exit status.
type OnlinePTYResult struct {
	Files           map[string][]byte
	GuestExitStatus *int
	Transaction     string
}

// WorkOnlineChangesPTYWithState requires a real foreground Linux controlling
// terminal. Remote workers supply a fresh owned slave, never a pipe or host mount.
// Live bytes cannot be recalled; this API grants no cancellation/recovery proof.
func WorkOnlineChangesPTYWithState(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, policy OnlinePolicy, auth LimitedProviderAuth, in io.Reader, out, stderr io.Writer) (result OnlinePTYResult, err error) {
	if ctx == nil || ctx.Err() != nil || CheckOnlineOwnerPlatform() != nil || state == "" || !imageID.MatchString(image) || ValidateOnlinePolicy(policy) != nil || !validLimitedProviderAuth(auth) || !validChangeCandidates(files, candidates) || !validOnlinePTYArgv(argv) {
		return result, &OnlineRefusal{Phase: "preflight"}
	}
	if strings.Contains(argv[2], string(auth.Token)) {
		return result, &OnlineRefusal{Phase: "preflight"}
	}
	for _, b := range files {
		if bytes.Contains(b, auth.Token) {
			return result, &OnlineRefusal{Phase: "preflight"}
		}
	}
	owned := LimitedProviderAuth{auth.Purpose, auth.Provider, append([]byte(nil), auth.Token...)}
	defer clear(owned.Token)
	online := &onlineSession{policy: copyOnlinePolicy(policy), auth: owned, interactive: true, phase: "preflight"}
	r, e := workWithRuntimeOptions(ctx, state, image, files, candidates, argv, in, out, stderr, true, online)
	if e != nil || ctx.Err() != nil {
		phase := online.failurePhase
		if phase == "" {
			phase = online.phase
		}
		return result, &OnlineRefusal{Transaction: online.transaction, Phase: phase, Detail: online.failureDetail, Firewall: online.firewallFacts}
	}
	for _, b := range r.Files {
		if bytes.Contains(b, owned.Token) {
			return result, &OnlineRefusal{Transaction: online.transaction, Phase: "auth-intake"}
		}
	}
	return OnlinePTYResult{Files: r.Files, Transaction: online.transaction}, nil
}

func validOnlinePTYArgv(argv []string) bool {
	return len(argv) == 3 && argv[0] == "/usr/local/libexec/anv-codex-agent-pty" && argv[1] == "--task" && len(argv[2]) > 0 && len(argv[2]) <= 12000 && utf8.ValidString(argv[2]) && !strings.ContainsRune(argv[2], 0) && strings.TrimSpace(argv[2]) != ""
}
