package guard

import (
	"context"
	"errors"
	"time"
)

// PodmanWorkFailureFacts is a bounded observation of a refused finite Work
// fence. It never proves a result, quiescence, cleanup, or permission to retry.
type PodmanWorkFailureFacts struct {
	Phase       string `json:"phase"`
	Fence       string `json:"fence"`
	Context     string `json:"context"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	PhaseMS     int64  `json:"phase_ms"`
	RemainingMS int64  `json:"remaining_ms"`
}

type podmanWorkFailure struct {
	base  error
	facts PodmanWorkFailureFacts
}

func (e *podmanWorkFailure) Error() string { return e.base.Error() }
func (e *podmanWorkFailure) Unwrap() error { return e.base }

func closedPodmanWorkPhase(s string) bool {
	switch s {
	case "admission", "plan", "api", "transaction", "provider-gates", "create", "initial-transition", "seed", "seeded-pause", "seeded-candidates", "seeded-bytes", "seeded-unpause", "agent", "rejected-cleanup", "final-pause", "frozen-candidates", "cleanup-seal", "cleanup-remove", "cleanup-close", "api-close", "collect-candidates":
		return true
	}
	return false
}

func closedPodmanWorkFence(s string) bool {
	switch s {
	case "none", "receiver", "pre-current", "paused-state", "pre-native", "candidate-read", "candidate-budget", "post-native", "post-current":
		return true
	}
	return false
}

// Valid checks only the fixed observation domain, not any backend authority.
func (f PodmanWorkFailureFacts) Valid() bool {
	return closedPodmanWorkPhase(f.Phase) && closedPodmanWorkFence(f.Fence) &&
		(f.Context == "active" || f.Context == "deadline" || f.Context == "cancelled") &&
		f.ElapsedMS >= 0 && f.ElapsedMS <= 86400000 && f.PhaseMS >= 0 && f.PhaseMS <= 86400000 &&
		f.RemainingMS >= -1 && f.RemainingMS <= 86400000
}

// PodmanWorkFailureCodes never renders an Error string or retains a lower
// cause. A copy prevents callers from mutating the error's fixed observations.
func PodmanWorkFailureCodes(err error) *PodmanWorkFailureFacts {
	var failure *podmanWorkFailure
	if !errors.As(err, &failure) || failure == nil || !failure.facts.Valid() {
		return nil
	}
	facts := failure.facts
	return &facts
}

func boundedWorkMillis(d time.Duration) int64 {
	if d < 0 {
		return 0
	}
	if d > 24*time.Hour {
		return 86400000
	}
	return d.Milliseconds()
}

func podmanWorkFailureAt(base error, ctx context.Context, phase, fence string, began, phaseBegan time.Time) error {
	if base == nil {
		return nil
	}
	// The checked rejected-result handoff is intentionally recognized by exact
	// concrete type in the existing owner adapter. Never wrap or replace it.
	if _, completed := base.(*podmanResultCleanupCompleted); completed {
		return base
	}
	if lower := PodmanWorkFailureCodes(base); lower != nil && fence == "none" {
		fence = lower.Fence
	}
	state := "active"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		state = "deadline"
	} else if ctx.Err() != nil {
		state = "cancelled"
	}
	remaining := int64(-1)
	if deadline, ok := ctx.Deadline(); ok {
		remaining = boundedWorkMillis(time.Until(deadline))
	}
	facts := PodmanWorkFailureFacts{phase, fence, state, boundedWorkMillis(time.Since(began)), boundedWorkMillis(time.Since(phaseBegan)), remaining}
	if !facts.Valid() {
		return base
	}
	return &podmanWorkFailure{base, facts}
}

// Retain the original outer refusal's identity/text, not a discarded collector
// cause's errors.Is membership. Only its already closed fence is copied.
func podmanCandidateFailure(base, cause error, ctx context.Context, phase string, began time.Time) error {
	fence := "none"
	if lower := PodmanWorkFailureCodes(cause); lower != nil {
		fence = lower.Fence
	}
	return podmanWorkFailureAt(base, ctx, phase, fence, began, began)
}
