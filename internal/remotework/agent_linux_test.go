//go:build linux

package remotework

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

type countedAgentInput struct {
	reader *bytes.Reader
	read   int
}

func (r *countedAgentInput) Read(b []byte) (int, error) {
	n, e := r.reader.Read(b)
	r.read += n
	return n, e
}

func TestRemoteWorkerRootOnlineProtocolOrderingAndRefusals(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("ANV_REQUIRE_ROOT_PROTOCOL") == "1" {
			t.Fatal("mandatory online root protocol control did not run as root")
		}
		t.Skip("native isolated root protocol fixture required; not backend/provider qualification")
	}
	for _, mode := range []string{"positive", "missing-pin", "wrong-policy", "podman-online", "policy-bytes", "capability-refusal", "changed-policy-after-cap", "changed-identity", "bad-request", "bad-auth", "trailing-auth", "changed-config-after-work", "terminal-result"} {
		t.Run(mode, func(t *testing.T) {
			base, states := privateFixture(t), privateFixture(t)
			policy := agentPolicyFixture()
			policyRaw, _ := json.Marshal(policy)
			policyPath := filepath.Join(base, "online-policy.json")
			fixtureWrite(t, policyPath, policyRaw)
			cfg := WorkerConfig{Kind: workerKind, Backend: "docker", Image: "sha256:" + strings.Repeat("d", 64), StateParent: states, OnlinePolicySHA256: hash(policyRaw)}
			if mode == "missing-pin" {
				cfg.OnlinePolicySHA256 = ""
			}
			if mode == "podman-online" {
				cfg.Backend = "podman"
				cfg.PodmanProfile = filepath.Join(base, "podman.json")
			}
			raw, _ := json.Marshal(cfg)
			name := filepath.Join(base, "config.json")
			fixtureWrite(t, name, raw)
			files, candidates, argv := agentInputs()
			r := ownedAgentRequest(strings.Repeat("a", 32), files, candidates, argv, hash(policyRaw))
			h := agentHeader{agentProtocol, r.Nonce, "docker", cfg.Image, hash(policyRaw), agentDigest(r), workerBinding{strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", runtime.GOARCH, strings.Repeat("b", 64), hash(raw)}}
			if mode == "wrong-policy" {
				h.PolicySHA256 = strings.Repeat("e", 64)
			}
			if mode == "bad-request" {
				r.PolicySHA256 = strings.Repeat("e", 64)
			}
			a := agentAuth{agentAuthKind, h.Nonce, h.PolicySHA256, h.RequestSHA256, guard.LimitedProviderAuthPurpose, "openai-codex", []byte("sk-synthetic-test-key")}
			if mode == "bad-auth" {
				a.Purpose = "project-vault"
			}
			var headerBytes, requestBytes, wire bytes.Buffer
			if frameWrite(&headerBytes, agentHeaderLimit, h) != nil || frameWrite(&requestBytes, requestLimit, r) != nil {
				t.Fatal("fixture frame")
			}
			wire.Write(headerBytes.Bytes())
			wire.Write(requestBytes.Bytes())
			if writeAgentAuth(&wire, a) != nil {
				t.Fatal("auth frame")
			}
			if mode == "trailing-auth" {
				wire.WriteByte(1)
			}
			input := &countedAgentInput{reader: bytes.NewReader(wire.Bytes())}
			if mode == "policy-bytes" {
				if e := os.WriteFile(policyPath, append(policyRaw, '\n'), 0600); e != nil {
					t.Fatal(e)
				}
			}
			caps, works, identities := 0, 0, 0
			identity := func() (string, string, string, error) {
				identities++
				worker := strings.Repeat("b", 64)
				if mode == "changed-identity" && identities > 2 {
					worker = strings.Repeat("c", 64)
				}
				return h.Expected.Machine, h.Expected.Boot, worker, nil
			}
			var observedAuth []byte
			ops := agentOperations{capability: func(ctx context.Context, state string, c WorkerConfig, p guard.OnlinePolicy) error {
				caps++
				if input.read != headerBytes.Len() || c.OnlinePolicySHA256 != hash(policyRaw) || agentPolicyHash(p) != hash(policyRaw) {
					t.Fatal("source/auth consumed before online capability")
				}
				if mode == "capability-refusal" {
					return &guard.OnlineRefusal{Phase: "agent-exec", Detail: "capability-exit", Transaction: "private-transaction"}
				}
				if mode == "changed-policy-after-cap" {
					if e := os.Rename(policyPath, policyPath+".retained"); e != nil {
						t.Fatal(e)
					}
					fixtureWrite(t, policyPath, policyRaw)
				}
				return nil
			}, work: func(ctx context.Context, state string, c WorkerConfig, r agentRequest, p guard.OnlinePolicy, auth guard.LimitedProviderAuth) (Result, error) {
				works++
				observedAuth = auth.Token
				if input.read != wire.Len() || agentContains(r.Files, r.Argv, auth.Token) || !bytes.Equal(auth.Token, []byte("sk-synthetic-test-key")) {
					t.Fatal("auth/public separation or EOF")
				}
				result := Result{r.Nonce, map[string][]byte{"main.txt": []byte("after\n")}, nil, nil, 0, agentDigest(r)}
				if mode == "changed-config-after-work" {
					if e := os.WriteFile(name, append(raw, '\n'), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "terminal-result" {
					result.ExitCode = 125
				}
				return result, nil
			}}
			var output bytes.Buffer
			e := serveProtocolUsing(context.Background(), name, input, &output, workerOperations{}, ops, identity)
			if mode == "capability-refusal" {
				facts := parseWorkerFailureChunk(WorkerFailureRecord(e))
				if facts == nil || facts.Stage != "source-free-capability" || facts.GuardPhase != "agent-exec" || facts.GuardDetail != "capability-exit" || !errors.Is(e, Err) || errors.Is(e, guard.Err) || e.Error() != Err.Error() || output.Len() != 0 || input.read != headerBytes.Len() || caps != 1 || works != 0 || identities != 2 {
					t.Fatal("capability refusal annotation changed call/order/error/publication boundary")
				}
			}
			if mode == "positive" {
				var ready agentReady
				var result agentResult
				if e != nil || frameRead(&output, agentHeaderLimit, &ready) != nil || ready.Kind != agentReadyKind || ready.Header != h || frameRead(&output, resultLimit, &result) != nil || result.Kind != agentResultKind || !validResult(result.Result, h.Nonce, h.RequestSHA256, candidates) || realEOF(&output) != nil || caps != 1 || works != 1 {
					t.Fatal("online worker positive", e)
				}
			} else if e == nil {
				t.Fatal("refused online protocol accepted")
			}
			if mode != "positive" {
				var ready agentReady
				if output.Len() > 0 {
					if frameRead(&output, agentHeaderLimit, &ready) != nil || realEOF(&output) != nil {
						t.Fatal("refused worker published a result")
					}
				}
				if mode != "changed-config-after-work" && mode != "terminal-result" && works != 0 {
					t.Fatal("work invoked on refused inputs")
				}
			}
			if len(observedAuth) > 0 && !bytes.Equal(observedAuth, make([]byte, len(observedAuth))) {
				t.Fatal("server auth not cleared")
			}
			if mode == "missing-pin" || mode == "wrong-policy" || mode == "podman-online" || mode == "policy-bytes" {
				entries, e := os.ReadDir(states)
				if e != nil || len(entries) != 0 || caps != 0 || input.read != headerBytes.Len() {
					t.Fatal("unconfigured online policy allocated/read source/auth")
				}
			}
		})
	}
	t.Log("ANV_REMOTE_ROOT_ONLINE_PROTOCOL_PASS")
}

func TestRemoteWorkerLegacyConfigBytesAndDispatchRemainCanonical(t *testing.T) {
	c := WorkerConfig{Kind: workerKind, Backend: "docker", Image: "sha256:" + strings.Repeat("a", 64), StateParent: "/var/lib/anv-remote"}
	raw, e := json.Marshal(c)
	if e != nil || !c.valid() || bytes.Contains(raw, []byte("online_policy")) {
		t.Fatal("legacy config format changed")
	}
	for _, extra := range []string{`,"online_policy_sha256":null}`, `,"online_policy_sha256":""}`} {
		malformed := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(extra)...)
		var parsed WorkerConfig
		if canonical(malformed, &parsed) == nil {
			t.Fatal("noncanonical online opt-in accepted")
		}
	}
	c.Backend = "podman"
	c.PodmanProfile = "/root/podman.json"
	c.OnlinePolicySHA256 = strings.Repeat("b", 64)
	if c.valid() {
		t.Fatal("unsupported Podman online policy accepted")
	}
	if os.Geteuid() != 0 {
		return
	}
	base, states := privateFixture(t), privateFixture(t)
	c = WorkerConfig{Kind: workerKind, Backend: "docker", Image: "sha256:" + strings.Repeat("a", 64), StateParent: states}
	raw, _ = json.Marshal(c)
	name := filepath.Join(base, "config.json")
	fixtureWrite(t, name, raw)
	h := header{Kind: protocol, Nonce: strings.Repeat("b", 32), Backend: "docker", Image: c.Image, Expected: workerBinding{strings.Repeat("c", 32), "11111111-2222-3333-4444-555555555555", runtime.GOARCH, strings.Repeat("d", 64), hash(raw)}}
	var input, output bytes.Buffer
	if frameWrite(&input, headerLimit, h) != nil {
		t.Fatal("legacy frame")
	}
	called := 0
	ops := workerOperations{capability: func(context.Context, string, WorkerConfig) error { called++; return nil }, work: func(context.Context, string, WorkerConfig, request) (Result, error) {
		t.Fatal("check-only work")
		return Result{}, Err
	}}
	identity := func() (string, string, string, error) {
		return h.Expected.Machine, h.Expected.Boot, h.Expected.WorkerSHA256, nil
	}
	if e := serveProtocolUsing(context.Background(), name, &input, &output, ops, agentOperations{}, identity); e != nil || called != 1 {
		t.Fatal("V1 dispatcher", e)
	}
	var got ready
	if frameRead(&output, headerLimit, &got) != nil || got.Header != h || realEOF(io.Reader(&output)) != nil {
		t.Fatal("V1 response changed")
	}
}
