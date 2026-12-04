package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
)

func TestReadyProbeClosedFailureObservation(t *testing.T) {
	for _, mode := range []string{"no-callback", "bad-nonce", "changed-binding", "nonzero-result", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			currentCalls := 0
			_, e := observe(ctx, func(_ context.Context, auth func() (guard.LimitedProviderAuth, error)) (remotework.Completed, error) {
				if mode != "no-callback" {
					auth()
				}
				if mode == "cancelled" {
					cancel()
				}
				result := remotework.Completed{}
				if mode == "nonzero-result" {
					result.ExitCode = 7
				}
				nonce := strings.Repeat("a", 32)
				if mode == "bad-nonce" {
					nonce = "private raw nonce"
				}
				return result, &remotework.Refusal{Nonce: nonce}
			}, func() bool { currentCalls++; return mode != "changed-binding" || currentCalls < 2 })
			if !errors.Is(e, refused) || e.Error() != refused.Error() {
				t.Fatal("probe refusal class changed")
			}
			var out bytes.Buffer
			renderProbeFailure(&out, e)
			prefix := refused.Error() + "\n" + probeFailurePrefix
			if !strings.HasPrefix(out.String(), prefix) || strings.Contains(out.String(), "private raw") || out.Len() > 4096 {
				t.Fatal("unclosed diagnostic")
			}
			var facts probeFailureFacts
			raw := bytes.TrimSuffix(out.Bytes()[len(prefix):], []byte{'\n'})
			if json.Unmarshal(raw, &facts) != nil || !facts.ObservationOnly || facts.ResultAuthority || facts.CleanupAuthority || facts.FullProductCompletion || facts.ClientStage != "unavailable" || facts.OriginalClientStage != "unavailable" || facts.SSHStderrObserved || facts.WorkerFailure != nil || facts.SSHStderrPrefix != nil {
				t.Fatal("observation gained authority")
			}
			expected := map[string]string{"no-callback": "callback-count", "bad-nonce": "remote-nonce", "changed-binding": "final-binding", "nonzero-result": "result-fields", "cancelled": "caller-context"}[mode]
			if facts.Stage != expected {
				t.Fatal("sampled predicate", facts.Stage, expected)
			}
			if mode == "no-callback" && currentCalls != 0 {
				t.Fatal("new binding reads on earlier refusal")
			}
			if mode == "bad-nonce" && currentCalls != 1 {
				t.Fatal("later binding read on earlier refusal")
			}
		})
	}
	var out bytes.Buffer
	renderProbeFailure(&out, failedProbe(context.Background(), "private stage", errors.New("private error"), 99, false, false))
	if strings.Contains(out.String(), "private") || !strings.Contains(out.String(), `"callback_count":2`) || !strings.Contains(out.String(), `"stage":"unavailable"`) {
		t.Fatal("unknown diagnostic not bounded")
	}
	out.Reset()
	renderProbeFailure(&out, refused)
	if out.String() != refused.Error()+"\n" {
		t.Fatal("untyped failure invented observation")
	}
}

func TestReadyProbeLocalArgumentsFailureIsClosed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	e := run(context.Background(), []string{"--auth-file", "private-key-path"}, &stdout)
	renderProbeFailure(&stderr, e)
	if stdout.Len() != 0 || strings.Contains(stderr.String(), "private-key-path") || !strings.Contains(stderr.String(), `"stage":"arguments"`) {
		t.Fatal("argument failure leaked input")
	}
}
