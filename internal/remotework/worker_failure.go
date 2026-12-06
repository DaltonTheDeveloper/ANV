package remotework

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

const workerFailurePrefix = "ANV_REMOTE_WORKER_FAILURE "

// WorkerFailureFacts is an observation of a refused worker predicate, never a
// result, delivery, cleanup or recovery claim. Every string has a closed domain.
type WorkerFailureFacts struct {
	Kind        string                        `json:"kind"`
	Stage       string                        `json:"stage"`
	GuardPhase  string                        `json:"guard_phase"`
	GuardDetail string                        `json:"guard_detail"`
	Context     string                        `json:"context,omitempty"`
	Podman      *guard.PodmanWorkFailureFacts `json:"podman,omitempty"`
}

type workerFailure struct{ facts WorkerFailureFacts }

func (e *workerFailure) Error() string { return Err.Error() }
func (e *workerFailure) Unwrap() error { return Err }

func closedWorkerFailureStage(stage string) string {
	switch stage {
	case "worker-entry", "worker-config", "online-policy", "worker-identity", "hello-binding", "state-parent", "pre-capability-binding", "state-initialization", "source-free-capability", "post-capability-binding", "ready-output", "public-request", "auth-intake", "request-binding", "agent-work", "result-output", "capability-work", "capability-result", "capability-context", "request-context", "request-currentness", "result-context", "result-currentness", "result-validation", "final-context", "final-currentness", "session-context", "worker-close", "unavailable":
		return stage
	}
	return "unavailable"
}

func workerFailureAt(stage string, cause error) error {
	phase, detail := guard.OnlineFailureCodes(cause)
	return &workerFailure{WorkerFailureFacts{Kind: "anv-remote-worker-failure-1", Stage: closedWorkerFailureStage(stage), GuardPhase: phase, GuardDetail: detail, Podman: guard.PodmanWorkFailureCodes(cause)}}
}

// WorkerFailureRecord is a single bounded canonical failure-only stderr record.
// Unknown worker errors yield unavailable codes; raw Error text is never read.
func WorkerFailureRecord(err error) []byte {
	if !errors.Is(err, Err) {
		return nil
	}
	facts := WorkerFailureFacts{Kind: "anv-remote-worker-failure-1", Stage: "unavailable", GuardPhase: "unavailable", GuardDetail: "unavailable"}
	var failure *workerFailure
	if errors.As(err, &failure) && failure != nil {
		facts.Stage = closedWorkerFailureStage(failure.facts.Stage)
		if closedFailureContext(failure.facts.Context) {
			facts.Context = failure.facts.Context
		}
		if failure.facts.Podman != nil && failure.facts.Podman.Valid() {
			copy := *failure.facts.Podman
			facts.Podman = &copy
		}
		facts.GuardPhase, facts.GuardDetail = guard.OnlineFailureCodes(&guard.OnlineRefusal{Phase: failure.facts.GuardPhase, Detail: failure.facts.GuardDetail})
	}
	raw, e := json.Marshal(facts)
	if e != nil || len(workerFailurePrefix)+len(raw)+1 > 512 {
		return nil
	}
	return append(append([]byte(workerFailurePrefix), raw...), '\n')
}

// Inspect only the first complete canonical record in the first nonempty SSH
// stderr chunk. Partial records are unavailable; no bytes are retained/joined.
func parseWorkerFailureChunk(chunk []byte) *WorkerFailureFacts {
	if len(chunk) > 512 {
		chunk = chunk[:512]
	}
	end := bytes.IndexByte(chunk, '\n')
	if end < 0 || end+1 > 512 || !bytes.HasPrefix(chunk[:end], []byte(workerFailurePrefix)) {
		return nil
	}
	raw := chunk[len(workerFailurePrefix):end]
	var facts WorkerFailureFacts
	if json.Unmarshal(raw, &facts) != nil || facts.Kind != "anv-remote-worker-failure-1" || closedWorkerFailureStage(facts.Stage) != facts.Stage {
		return nil
	}
	phase, detail := guard.OnlineFailureCodes(&guard.OnlineRefusal{Phase: facts.GuardPhase, Detail: facts.GuardDetail})
	if phase != facts.GuardPhase || detail != facts.GuardDetail || !closedFailureContext(facts.Context) || (facts.Podman != nil && !facts.Podman.Valid()) {
		return nil
	}
	canonical, e := json.Marshal(facts)
	if e != nil || !bytes.Equal(raw, canonical) {
		return nil
	}
	return &facts
}

func closedFailureContext(s string) bool {
	return s == "" || s == "active" || s == "deadline" || s == "cancelled"
}

func workerFailureContextAt(stage string, cause error, ctx context.Context) error {
	failure := workerFailureAt(stage, cause).(*workerFailure)
	var lower *workerFailure
	if errors.As(cause, &lower) && lower != nil {
		failure.facts = lower.facts
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		failure.facts.Context = "deadline"
	} else if ctx.Err() != nil {
		failure.facts.Context = "cancelled"
	} else {
		failure.facts.Context = "active"
	}
	return failure
}

// ObserveWorkerFailureChunk exposes only the same bounded canonical first-chunk
// parser used by refusal diagnostics. It conveys no result/cleanup authority.
func ObserveWorkerFailureChunk(chunk []byte) *WorkerFailureFacts {
	return parseWorkerFailureChunk(chunk)
}
