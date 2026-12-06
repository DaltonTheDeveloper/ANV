package trustedapplication

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"net"
	"sync/atomic"
)

const FailureRecordLimit = 512
const FailurePrefix = "ANV_TRUSTED_APPLICATION_FAILURE "
const WorkerFailurePrefix = "ANV_TRUSTED_APPLICATION_WORKER_FAILURE "
const failureKind = "anv-guarded-application-failure-1"
const workerFailureKind = "anv-guarded-application-worker-failure-1"

var clientFailureStages = []string{"unavailable", "attempt-begin", "owner-context", "approval", "owner-current", "profile", "profile-target", "transport-key", "tcp-dial", "handshake-deadline", "ssh-handshake", "session-deadline", "ssh-session", "stdin-pipe", "stdout-pipe", "worker-start", "hello-write", "ready-frame", "ready-binding", "lazy-resolver", "selected-validation", "selected-write", "input-close", "result-frame", "result-validation", "result-eof", "ssh-wait", "final-binding", "session-close", "client-close", "connection-close", "final-context"}
var workerFailureStages = []string{"unavailable", "worker-entry", "worker-pipes", "worker-self", "worker-config", "worker-identity", "worker-admission", "hello-frame", "hello-binding", "approval", "approval-binding", "framing-closers", "worker-reservation", "state-directory", "guard-prepare", "bootstrap-binding", "ready-output", "selected-frame", "selected-binding-eof", "application-run", "application-close-current", "result-output", "worker-lease-close", "worker-context", "worker-self-close", "reservation-close", "application-defer-close", "session-context"}

func closedClientStage(s string) string {
	for _, x := range clientFailureStages {
		if s == x {
			return x
		}
	}
	return "unavailable"
}
func closedWorkerStage(s string) string {
	for _, x := range workerFailureStages {
		if s == x {
			return x
		}
	}
	return "unavailable"
}

// FailureFacts is hint-only metadata for an error, never an Outcome.
type FailureFacts struct {
	Kind        string `json:"kind"`
	ClientStage string `json:"client_stage"`
	StderrSeen  bool   `json:"stderr_seen"`
	WorkerStage string `json:"worker_stage"`
	GuardStage  string `json:"guard_stage"`
}
type workerFacts struct {
	Kind        string `json:"kind"`
	WorkerStage string `json:"worker_stage"`
	GuardStage  string `json:"guard_stage"`
}
type failure struct {
	facts      FailureFacts
	workerOnly bool
}

func (f *failure) Error() string { return Err.Error() }
func (f *failure) Unwrap() error { return Err }
func ownerFailureAt(stage string, cause error) error {
	var old *failure
	if errors.As(cause, &old) && old != nil && !old.workerOnly {
		return old
	}
	return &failure{facts: FailureFacts{failureKind, closedClientStage(stage), false, "unavailable", "unavailable"}}
}
func workerFailureAt(stage string, cause error) error {
	var old *failure
	if errors.As(cause, &old) && old != nil && old.workerOnly {
		return old
	}
	return &failure{facts: FailureFacts{failureKind, "unavailable", false, closedWorkerStage(stage), guard.ApplicationFailureCode(cause)}, workerOnly: true}
}
func workerSessionFailureAt(stage string, session guard.ApplicationSession) error {
	f := workerFailureAt(stage, nil).(*failure)
	f.facts.GuardStage = guard.ApplicationSessionFailureCode(session)
	return f
}
func FailureCodes(err error) *FailureFacts {
	var f *failure
	if !errors.As(err, &f) || f == nil {
		return nil
	}
	copy := f.facts
	copy.Kind = failureKind
	copy.ClientStage = closedClientStage(copy.ClientStage)
	copy.WorkerStage = closedWorkerStage(copy.WorkerStage)
	if !guard.ApplicationFailureCodeValid(copy.GuardStage) {
		copy.GuardStage = "unavailable"
	}
	return &copy
}
func FailureRecord(err error) []byte {
	var f *failure
	if !errors.As(err, &f) || f == nil || f.workerOnly {
		return nil
	}
	facts := FailureCodes(err)
	raw, e := json.Marshal(facts)
	if e != nil || len(FailurePrefix)+len(raw)+1 > FailureRecordLimit {
		return nil
	}
	return append(append([]byte(FailurePrefix), raw...), '\n')
}
func WorkerFailureRecord(err error) []byte {
	var f *failure
	if !errors.As(err, &f) || f == nil || !f.workerOnly {
		return nil
	}
	facts := FailureCodes(err)
	raw, e := json.Marshal(workerFacts{workerFailureKind, facts.WorkerStage, facts.GuardStage})
	if e != nil || len(WorkerFailurePrefix)+len(raw)+1 > FailureRecordLimit {
		return nil
	}
	return append(append([]byte(WorkerFailurePrefix), raw...), '\n')
}
func parseWorkerFailure(chunk []byte) *workerFacts {
	if len(chunk) > FailureRecordLimit {
		chunk = chunk[:FailureRecordLimit]
	}
	end := bytes.IndexByte(chunk, '\n')
	if end < 0 || !bytes.HasPrefix(chunk[:end], []byte(WorkerFailurePrefix)) {
		return nil
	}
	raw := chunk[len(WorkerFailurePrefix):end]
	var facts workerFacts
	if canonical(raw, &facts) != nil || facts.Kind != workerFailureKind || closedWorkerStage(facts.WorkerStage) != facts.WorkerStage || !guard.ApplicationFailureCodeValid(facts.GuardStage) {
		return nil
	}
	return &facts
}

type failureStderr struct {
	conn   net.Conn
	seen   *atomic.Bool
	worker *atomic.Pointer[workerFacts]
}

func (w failureStderr) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return (rejectStderr{w.conn}).Write(p)
	}
	first := !w.seen.Swap(true)
	n, e := (rejectStderr{w.conn}).Write(p)
	if first {
		if facts := parseWorkerFailure(p); facts != nil {
			w.worker.Store(facts)
		}
	}
	return n, e
}
