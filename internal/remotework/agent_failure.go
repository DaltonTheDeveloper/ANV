package remotework

import (
	"errors"
	"net"
	"sync/atomic"
)

// A failure-only annotation preserves the original Refusal text and chain.
// No stage is execution, request-delivery, cleanup or recovery authority.
type agentFailure struct {
	refusal *Refusal
	stage   string
}

func (e *agentFailure) Error() string { return e.refusal.Error() }
func (e *agentFailure) Unwrap() error { return e.refusal }

func closedAgentFailureStage(stage string) string {
	switch stage {
	case "public-request", "profile", "transport-key", "tcp-dial", "handshake-deadline", "ssh-handshake", "session-deadline", "ssh-session", "stdin-pipe", "stdout-pipe", "worker-start", "hello-write", "ready-frame", "ready-kind", "ready-header", "ready-context", "ready-binding", "auth-callback", "auth-format", "auth-public-material", "auth-context", "auth-binding", "public-request-write", "auth-write", "input-close", "result-frame", "result-kind", "result-validation", "result-auth-material", "result-eof", "ssh-wait", "final-context", "final-binding", "ssh-extended-stderr":
		return stage
	}
	return "unavailable"
}

// AgentFailureStage reports only a fixed sampled client predicate. It does not
// reveal raw errors, worker output, keys, paths or remote resource state.
func AgentFailureStage(err error) string {
	var failure *agentFailure
	if !errors.As(err, &failure) {
		return "unavailable"
	}
	return closedAgentFailureStage(failure.stage)
}

type agentRejectSSHStderr struct {
	conn net.Conn
	seen *atomic.Bool
}

func (w agentRejectSSHStderr) Write(p []byte) (int, error) {
	w.seen.Store(true)
	return (rejectSSHStderr{w.conn}).Write(p)
}
