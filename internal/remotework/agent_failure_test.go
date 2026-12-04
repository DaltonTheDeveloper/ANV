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
	for _, mode := range []string{"missing-ready", "wrong-kind", "wrong-header", "ssh-stderr", "callback-error"} {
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
			expected := map[string]string{"missing-ready": "ready-frame", "wrong-kind": "ready-kind", "wrong-header": "ready-header", "ssh-stderr": "ssh-extended-stderr", "callback-error": "auth-callback"}[mode]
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
		})
	}
	for _, e := range []error{nil, Err, errors.New("private cause"), &Refusal{Nonce: strings.Repeat("a", 32)}, &agentFailure{&Refusal{Nonce: strings.Repeat("a", 32)}, "private raw cause"}} {
		if AgentFailureStage(e) != "unavailable" {
			t.Fatal("nonclosed stage exposed")
		}
	}
}
