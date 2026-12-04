package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
)

const probeFailurePrefix = "ANV_READY_PROBE_FAILURE "

type probeFailureFacts struct {
	Kind                  string                           `json:"kind"`
	Stage                 string                           `json:"stage"`
	ClientStage           string                           `json:"client_stage"`
	OriginalClientStage   string                           `json:"original_client_stage"`
	SSHStderrObserved     bool                             `json:"ssh_stderr_observed"`
	WorkerFailure         *remotework.WorkerFailureFacts   `json:"worker_failure,omitempty"`
	SSHStderrPrefix       *remotework.SSHStderrPrefixFacts `json:"ssh_stderr_prefix,omitempty"`
	CallbackCount         int32                            `json:"callback_count"`
	CallbackAdmitted      bool                             `json:"callback_admitted"`
	CallerContext         string                           `json:"caller_context"`
	ResultFieldsPresent   bool                             `json:"result_fields_present"`
	ObservationOnly       bool                             `json:"observation_only"`
	ResultAuthority       bool                             `json:"result_authority"`
	CleanupAuthority      bool                             `json:"cleanup_authority"`
	FullProductCompletion bool                             `json:"full_product_completion"`
}
type probeFailure struct{ facts probeFailureFacts }

func (e *probeFailure) Error() string { return refused.Error() }
func (e *probeFailure) Unwrap() error { return refused }
func closedProbeStage(stage string) string {
	switch stage {
	case "arguments", "policy-file", "policy-binding", "profile-file", "profile-binding", "transport-file", "transport-domain", "local-context", "local-binding", "remote-error", "remote-error-class", "remote-refusal", "remote-nonce", "callback-count", "callback-admitted", "caller-context", "final-binding", "final-context", "result-current", "result-fields", "receipt-encoding", "receipt-output", "receipt-context", "receipt-binding", "receipt-final-context":
		return stage
	}
	return "unavailable"
}
func probeContext(ctx context.Context) string {
	if ctx == nil {
		return "unavailable"
	}
	e := ctx.Err()
	if e == nil {
		return "active"
	}
	if errors.Is(e, context.DeadlineExceeded) {
		return "deadline"
	}
	return "cancelled"
}
func failedProbe(ctx context.Context, stage string, source error, count int32, admitted, present bool) error {
	if count < 0 {
		count = 0
	}
	if count > 2 {
		count = 2
	}
	original, stderrSeen, worker := remotework.AgentFailureObservation(source)
	return &probeFailure{probeFailureFacts{Kind: "anv-agent-ready-probe-failure-1", Stage: closedProbeStage(stage), ClientStage: remotework.AgentFailureStage(source), OriginalClientStage: original, SSHStderrObserved: stderrSeen, WorkerFailure: worker, SSHStderrPrefix: remotework.AgentStderrPrefixObservation(source), CallbackCount: count, CallbackAdmitted: admitted, CallerContext: probeContext(ctx), ResultFieldsPresent: present, ObservationOnly: true}}
}
func renderProbeFailure(out io.Writer, e error) {
	io.WriteString(out, refused.Error()+"\n")
	var failure *probeFailure
	if !errors.As(e, &failure) {
		return
	}
	raw, err := json.Marshal(failure.facts)
	if err != nil || len(raw) > 2048 {
		return
	}
	io.WriteString(out, probeFailurePrefix+string(raw)+"\n")
}
