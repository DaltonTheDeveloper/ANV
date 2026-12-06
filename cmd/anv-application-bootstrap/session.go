package main

import (
	"context"
	"io"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

type sessionHooks struct {
	now     func() time.Time
	admit   func(applicationapproval.BootstrapRequest) error
	arm     func(time.Time) error
	execute func(context.Context, []string, []string) error
}

// serve speaks only the image bootstrap protocol. It is not a host execution
// API. The sole production caller first requires the actual private init role.
// No selected bytes, application streams or error strings are rendered.
func serve(ctx context.Context, input io.ReadCloser, output io.Writer, hooks sessionHooks) (succeeded bool) {
	if input == nil || output == nil {
		return false
	}
	closed := false
	defer func() {
		if !closed {
			_ = input.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || hooks.now == nil || hooks.admit == nil || hooks.arm == nil || hooks.execute == nil {
		return false
	}
	var request applicationapproval.BootstrapRequest
	if applicationapproval.ReadFrame(input, applicationapproval.PublicLimit, &request) != nil || !request.Valid(hooks.now()) || hooks.admit(request) != nil {
		return false
	}
	deadline := time.Unix(request.ExpiresUnix, 0)
	if hooks.arm(deadline) != nil || !request.Valid(hooks.now()) || ctx.Err() != nil {
		return false
	}
	lifetime, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	ready := applicationapproval.BootstrapReady{Kind: applicationapproval.BootstrapReadyKind, Version: 1, Nonce: request.Nonce, RequestSHA256: request.RequestSHA256}
	if applicationapproval.WriteFrame(output, applicationapproval.PublicLimit, ready) != nil {
		return false
	}
	defer func() {
		outcome := applicationapproval.BootstrapOutcome{Kind: applicationapproval.BootstrapOutcomeKind, Version: 1, Nonce: request.Nonce, RequestSHA256: request.RequestSHA256, Succeeded: succeeded}
		if applicationapproval.WriteFrame(output, applicationapproval.PublicLimit, outcome) != nil {
			succeeded = false
		}
	}()
	var selected applicationapproval.SelectedValues
	defer selected.Clear()
	if applicationapproval.ReadFrame(input, applicationapproval.SelectedLimit, &selected) != nil || !selected.Valid(request) || applicationapproval.EOF(input) != nil {
		return false
	}
	// Complete real EOF and checked intake closure precede any application
	// process, not just selected-frame parsing. Child stdin is a separate null FD.
	if input.Close() != nil {
		closed = true
		return false
	}
	closed = true
	if lifetime.Err() != nil || !request.Valid(hooks.now()) {
		return false
	}
	environment := childEnvironment(selected)
	defer func() {
		for i := range environment {
			environment[i] = ""
		}
	}()
	// Native execution rechecks immutable application custody immediately before
	// Start. The selected environment never mutates this init's own environment.
	if hooks.execute(lifetime, append([]string(nil), request.Argv...), environment) != nil || lifetime.Err() != nil || !request.Valid(hooks.now()) {
		return false
	}
	return true
}

func childEnvironment(selected applicationapproval.SelectedValues) []string {
	environment := make([]string, 1, len(selected.Entries)+1)
	environment[0] = applicationapproval.FixedPATH
	for _, entry := range selected.Entries {
		environment = append(environment, entry.Name+"="+string(entry.Value))
	}
	return environment
}
