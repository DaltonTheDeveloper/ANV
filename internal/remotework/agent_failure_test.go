package remotework

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
)

func TestRemoteAgentClosedFailurePreservesRefusalAndNoDelivery(t *testing.T) {
	for _, mode := range []string{"missing-ready", "wrong-kind", "wrong-header", "ssh-stderr", "worker-record", "partial-worker-record", "callback-error"} {
		t.Run(mode, func(t *testing.T) {
			var callbacks atomic.Int32
			var delivered atomic.Bool
			x := fakeEndpoint(t, func(ch ssh.Channel, _ Profile) uint32 {
				var h agentHeader
				if frameRead(ch, agentHeaderLimit, &h) != nil {
					return 1
				}
				if mode == "missing-ready" {
					return 1
				}
				if mode == "ssh-stderr" {
					_, _ = ch.Stderr().Write([]byte("private synthetic error must not escape"))
					return 1
				}
				if mode == "worker-record" || mode == "partial-worker-record" {
					record := WorkerFailureRecord(workerFailureAt("source-free-capability", &guard.OnlineRefusal{Phase: "agent-exec", Detail: "capability-exit"}))
					if mode == "partial-worker-record" {
						record = record[:len(record)/2]
					}
					_, _ = ch.Stderr().Write(record)
					var req agentRequest
					if frameRead(ch, requestLimit, &req) == nil {
						delivered.Store(true)
					}
					return 1
				}
				r := agentReady{agentReadyKind, h}
				if mode == "wrong-kind" {
					r.Kind = "untrusted private marker"
				}
				if mode == "wrong-header" {
					r.Header.PolicySHA256 = strings.Repeat("e", 64)
				}
				if frameWrite(ch, agentHeaderLimit, r) != nil {
					return 1
				}
				if mode == "callback-error" {
					var request agentRequest
					if frameRead(ch, requestLimit, &request) == nil {
						delivered.Store(true)
					}
				}
				return 0
			})
			files, candidates, argv := agentInputs()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			value, e := RunAgent(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), files, candidates, argv, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) {
				callbacks.Add(1)
				return guard.LimitedProviderAuth{}, errors.New("private callback detail")
			})
			var refusal *Refusal
			if e == nil || !errors.Is(e, Err) || !errors.As(e, &refusal) || len(refusal.Nonce) != 32 || e.Error() != refusal.Error() || value.Current() || value.Files != nil || value.Nonce != "" || value.RequestSHA256 != "" {
				t.Fatal("original refusal class/result changed", e)
			}
			expected := map[string]string{"missing-ready": "ready-frame", "wrong-kind": "ready-kind", "wrong-header": "ready-header", "ssh-stderr": "ssh-extended-stderr", "worker-record": "ssh-extended-stderr", "partial-worker-record": "ssh-extended-stderr", "callback-error": "auth-callback"}[mode]
			if AgentFailureStage(e) != expected {
				t.Fatal("closed sampled stage", AgentFailureStage(e), expected)
			}
			n := int32(0)
			if mode == "callback-error" {
				n = 1
			}
			if callbacks.Load() != n || delivered.Load() {
				t.Fatal("callback/request ordering changed")
			}
			original, stderrSeen, worker := AgentFailureObservation(e)
			if original == "unavailable" || original == "ssh-extended-stderr" || stderrSeen != (expected == "ssh-extended-stderr") || (worker != nil) != (mode == "worker-record") {
				t.Fatal("client predicate/first-chunk worker observation lost")
			}
			if worker != nil {
				if worker.Stage != "source-free-capability" || worker.GuardDetail != "capability-exit" {
					t.Fatal("wrong worker observation")
				}
				worker.Stage = "private mutation"
				_, _, again := AgentFailureObservation(e)
				if again == nil || again.Stage != "source-free-capability" {
					t.Fatal("observation aliases retained state")
				}
			}
			prefix := AgentStderrPrefixObservation(e)
			if (prefix != nil) != stderrSeen {
				t.Fatal("first rejected prefix observation missing or invented")
			}
			if prefix != nil {
				expectedClass := map[string]string{"worker-record": "worker-record-complete", "partial-worker-record": "worker-record-partial", "ssh-stderr": "other"}[mode]
				if !prefix.valid() || prefix.Class != expectedClass || !prefix.CoveredFirstWrite {
					t.Fatal("SSH prefix metadata changed delivery/refusal")
				}
			}
		})
	}
	for _, e := range []error{nil, Err, errors.New("private cause"), &Refusal{Nonce: strings.Repeat("a", 32)}, &agentFailure{refusal: &Refusal{Nonce: strings.Repeat("a", 32)}, stage: "private raw cause"}} {
		if AgentFailureStage(e) != "unavailable" {
			t.Fatal("nonclosed stage exposed")
		}
	}
}
