package remotework

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

const workerFailurePrefix = "ANV_REMOTE_WORKER_FAILURE "

// WorkerFailureFacts is an observation of a refused worker predicate, never a
// result, delivery, cleanup or recovery claim. Every string has a closed domain.
type WorkerFailureFacts struct {
	Kind        string `json:"kind"`
	Stage       string `json:"stage"`
	GuardPhase  string `json:"guard_phase"`
	GuardDetail string `json:"guard_detail"`
}

type workerFailure struct{ facts WorkerFailureFacts }

func (e *workerFailure) Error() string { return Err.Error() }
func (e *workerFailure) Unwrap() error { return Err }

func closedWorkerFailureStage(stage string) string {
	switch stage {
	case "worker-entry", "worker-config", "online-policy", "worker-identity", "hello-binding", "state-parent", "pre-capability-binding", "state-initialization", "source-free-capability", "post-capability-binding", "ready-output", "public-request", "auth-intake", "request-binding", "agent-work", "result-output", "unavailable":
		return stage
	}
	return "unavailable"
}

func workerFailureAt(stage string, cause error) error {
	phase, detail := guard.OnlineFailureCodes(cause)
	return &workerFailure{WorkerFailureFacts{"anv-remote-worker-failure-1", closedWorkerFailureStage(stage), phase, detail}}
}

// WorkerFailureRecord is a single bounded canonical failure-only stderr record.
// Unknown worker errors yield unavailable codes; raw Error text is never read.
func WorkerFailureRecord(err error) []byte {
	if !errors.Is(err, Err) {
		return nil
	}
	facts := WorkerFailureFacts{"anv-remote-worker-failure-1", "unavailable", "unavailable", "unavailable"}
	var failure *workerFailure
	if errors.As(err, &failure) && failure != nil {
		facts.Stage = closedWorkerFailureStage(failure.facts.Stage)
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
	if phase != facts.GuardPhase || detail != facts.GuardDetail {
		return nil
	}
	canonical, e := json.Marshal(facts)
	if e != nil || !bytes.Equal(raw, canonical) {
		return nil
	}
	return &facts
}
