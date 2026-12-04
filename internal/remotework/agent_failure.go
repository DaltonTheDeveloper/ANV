package remotework

import (
	"errors"
	"net"
	"sync/atomic"
)

// A failure-only annotation preserves the original Refusal text and chain.
// No stage is execution, request-delivery, cleanup or recovery authority.
type agentFailure struct {
	refusal      *Refusal
	stage        string
	clientStage  string
	stderrSeen   bool
	worker       *WorkerFailureFacts
	stderrPrefix *SSHStderrPrefixFacts
}

// AgentFailureObservation preserves the original client predicate separately
// from the legacy stderr stage. Worker facts are untrusted observations only.
func AgentFailureObservation(err error) (clientStage string, stderrSeen bool, worker *WorkerFailureFacts) {
	var failure *agentFailure
	if !errors.As(err, &failure) || failure == nil {
		return "unavailable", false, nil
	}
	if failure.worker != nil {
		copy := *failure.worker
		worker = &copy
	}
	return closedAgentFailureStage(failure.clientStage), failure.stderrSeen, worker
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
	conn   net.Conn
	seen   *atomic.Bool
	worker *atomic.Pointer[WorkerFailureFacts]
	prefix *atomic.Pointer[SSHStderrPrefixFacts]
}

func (w agentRejectSSHStderr) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return (rejectSSHStderr{w.conn}).Write(p)
	}
	first := !w.seen.Swap(true)
	n, err := (rejectSSHStderr{w.conn}).Write(p)
	if first && w.prefix != nil {
		w.prefix.Store(rejectedSSHStderrPrefix(p))
	}
	if first && w.worker != nil {
		if facts := parseWorkerFailureChunk(p); facts != nil {
			w.worker.Store(facts)
		}
	}
	return n, err
}
