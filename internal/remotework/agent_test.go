package remotework

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
)

func agentPolicyFixture() guard.OnlinePolicy {
	return guard.OnlinePolicy{Kind: guard.OnlinePolicyKind, Destinations: []guard.OnlineDestination{{Host: "api.openai.com", Addresses: []string{"1.1.1.1"}, Port: 443}}}
}

func agentInputs() (map[string][]byte, []string, []string) {
	return map[string][]byte{"main.txt": []byte("before\n")}, []string{"main.txt", "new.txt"}, []string{"/usr/local/libexec/anv-codex-agent", "--task", "Edit the synthetic application and run its tests."}
}

func TestRemoteAgentSameConnectionReadyBeforeLazyAuthAndBoundResult(t *testing.T) {
	policy := agentPolicyFixture()
	var calls atomic.Int32
	var accepted atomic.Bool
	token := []byte("sk-synthetic-provider-key-test-only")
	x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
		var h agentHeader
		if frameRead(ch, agentHeaderLimit, &h) != nil || h.Kind != agentProtocol || h.Backend != "docker" || h.PolicySHA256 != agentPolicyHash(policy) || h.Expected.ConfigSHA256 != p.ConfigSHA256 || calls.Load() != 0 {
			return 1
		}
		if frameWrite(ch, agentHeaderLimit, agentReady{agentReadyKind, h}) != nil {
			return 1
		}
		var r agentRequest
		if frameRead(ch, requestLimit, &r) != nil || !validAgentRequest(r) || agentDigest(r) != h.RequestSHA256 || r.PolicySHA256 != h.PolicySHA256 {
			return 1
		}
		a, e := readAgentAuth(ch, h)
		defer clear(a.Token)
		if e != nil || !bytes.Equal(a.Token, []byte("sk-synthetic-provider-key-test-only")) || realEOF(ch) != nil || agentContains(r.Files, r.Argv, a.Token) {
			return 1
		}
		accepted.Store(true)
		result := Result{h.Nonce, map[string][]byte{"main.txt": []byte("after\n")}, []byte("online fixture complete\n"), nil, 0, h.RequestSHA256}
		if frameWrite(ch, resultLimit, agentResult{agentResultKind, result}) != nil {
			return 1
		}
		return 0
	})
	files, candidates, argv := agentInputs()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, e := RunAgent(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), files, candidates, argv, policy, func() (guard.LimitedProviderAuth, error) {
		calls.Add(1)
		return guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: token}, nil
	})
	if e != nil || !result.Current() || !accepted.Load() || calls.Load() != 1 || string(result.Files["main.txt"]) != "after\n" {
		t.Fatal("ordered online result", e)
	}
	if !bytes.Equal(token, make([]byte, len(token))) {
		t.Fatal("callback-owned auth was not cleared")
	}
	if string(files["main.txt"]) != "before\n" {
		t.Fatal("input modified")
	}
}

func TestRemoteAgentBadReadyNeverReadsLimitedAuth(t *testing.T) {
	for _, mode := range []string{"legacy", "policy", "binding", "nonce", "cap-kind", "ssh-stderr", "missing-ready"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
				var h agentHeader
				if frameRead(ch, agentHeaderLimit, &h) != nil {
					return 1
				}
				r := agentReady{agentReadyKind, h}
				switch mode {
				case "legacy":
					_ = frameWrite(ch, headerLimit, ready{Header: header{Kind: protocol}})
					return 0
				case "policy":
					r.Header.PolicySHA256 = strings.Repeat("e", 64)
				case "binding":
					r.Header.Expected.ConfigSHA256 = strings.Repeat("e", 64)
				case "nonce":
					r.Header.Nonce = strings.Repeat("e", 32)
				case "cap-kind":
					r.Kind = "offline-not-online-capability"
				case "ssh-stderr":
					_, _ = ch.Stderr().Write([]byte("unexpected"))
					return 1
				case "missing-ready":
					return 1
				}
				_ = frameWrite(ch, agentHeaderLimit, r)
				return 0
			})
			files, candidates, argv := agentInputs()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result, e := RunAgent(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), files, candidates, argv, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) { calls.Add(1); return guard.LimitedProviderAuth{}, nil })
			if e == nil || calls.Load() != 0 || result.binding != nil || len(result.Files) != 0 {
				t.Fatal("auth read before approved ready")
			}
		})
	}
}

func TestRemoteAgentAuthLeakOrBadResultWithholdsPublication(t *testing.T) {
	for _, mode := range []string{"public-token", "returned-token", "wrong-request", "wrong-result-kind", "trailing", "guest-terminal", "ssh-exit", "changed-owner-key", "auth-callback-error", "auth-callback-cancel"} {
		t.Run(mode, func(t *testing.T) {
			token := []byte("sk-synthetic-provider-key-test-only")
			var received atomic.Bool
			x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
				var h agentHeader
				if frameRead(ch, agentHeaderLimit, &h) != nil || frameWrite(ch, agentHeaderLimit, agentReady{agentReadyKind, h}) != nil {
					return 1
				}
				var r agentRequest
				if frameRead(ch, requestLimit, &r) != nil {
					return 1
				}
				received.Store(true)
				a, e := readAgentAuth(ch, h)
				defer clear(a.Token)
				if e != nil || realEOF(ch) != nil {
					return 1
				}
				result := agentResult{agentResultKind, Result{h.Nonce, r.Files, nil, nil, 0, h.RequestSHA256}}
				switch mode {
				case "returned-token":
					result.Result.Stdout = append([]byte(nil), a.Token...)
				case "wrong-request":
					result.Result.RequestSHA256 = strings.Repeat("e", 64)
				case "wrong-result-kind":
					result.Kind = "legacy-finite-result"
				case "guest-terminal":
					result.Result.ExitCode = 125
				}
				if frameWrite(ch, resultLimit, result) != nil {
					return 1
				}
				if mode == "changed-owner-key" {
					raw, e := os.ReadFile(p.KeyPath)
					if e != nil || os.Rename(p.KeyPath, p.KeyPath+".retained") != nil {
						return 1
					}
					fixtureWrite(t, p.KeyPath, raw)
				}
				if mode == "trailing" {
					_, _ = ch.Write([]byte{1})
				}
				if mode == "ssh-exit" {
					return 1
				}
				return 0
			})
			files, candidates, argv := agentInputs()
			if mode == "public-token" {
				files["main.txt"] = append(append([]byte(nil), token...), '\n')
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result, e := RunAgent(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), files, candidates, argv, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) {
				auth := guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: token}
				if mode == "auth-callback-error" {
					return auth, errors.New("synthetic credential read failure")
				}
				if mode == "auth-callback-cancel" {
					cancel()
				}
				return auth, nil
			})
			if e == nil || result.binding != nil || len(result.Files) != 0 {
				t.Fatal("refused online result became usable")
			}
			if (mode == "public-token" || mode == "auth-callback-error" || mode == "auth-callback-cancel") && received.Load() {
				t.Fatal("provider key leaked into public request")
			}
			if !bytes.Equal(token, make([]byte, len(token))) {
				t.Fatal("auth not cleared on refusal")
			}
		})
	}
}

func TestRemoteAgentKnownTransportMaterialNeverEntersPublicRequest(t *testing.T) {
	for _, mode := range []string{"key-json", "seed-base64", "profile-json"} {
		t.Run(mode, func(t *testing.T) {
			x := fakeEndpoint(t, func(ssh.Channel, Profile) uint32 { t.Error("transport material reached a connection"); return 1 })
			key, _ := os.ReadFile(x.profile.KeyPath)
			var k transportKey
			if json.Unmarshal(key, &k) != nil {
				t.Fatal("fixture")
			}
			material := key
			if mode == "seed-base64" {
				material = []byte(base64.StdEncoding.EncodeToString(k.Seed))
			}
			if mode == "profile-json" {
				material, _ = os.ReadFile(x.name)
			}
			files, candidates, argv := agentInputs()
			files["main.txt"] = append(append([]byte(nil), material...), '\n')
			var authCalls atomic.Int32
			_, e := RunAgent(context.Background(), x.name, x.digest, "sha256:"+strings.Repeat("d", 64), files, candidates, argv, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) { authCalls.Add(1); return guard.LimitedProviderAuth{}, nil })
			clear(k.Seed)
			clear(key)
			if e == nil || authCalls.Load() != 0 || x.calls.Load() != 0 {
				t.Fatal("private transport material accepted")
			}
		})
	}
}

func TestRemoteAgentAuthFrameIsClosedBoundedAndCanonical(t *testing.T) {
	h := agentHeader{Kind: agentProtocol, Nonce: strings.Repeat("a", 32), PolicySHA256: strings.Repeat("b", 64), RequestSHA256: strings.Repeat("c", 64)}
	a := agentAuth{agentAuthKind, h.Nonce, h.PolicySHA256, h.RequestSHA256, guard.LimitedProviderAuthPurpose, "openai-codex", []byte("sk-synthetic-test-key")}
	var good bytes.Buffer
	if writeAgentAuth(&good, a) != nil {
		t.Fatal("auth frame")
	}
	decoded, e := readAgentAuth(bytes.NewReader(good.Bytes()), h)
	if e != nil || !bytes.Equal(decoded.Token, a.Token) {
		t.Fatal("auth positive", e)
	}
	clear(decoded.Token)
	for _, raw := range [][]byte{nil, good.Bytes()[:3], good.Bytes()[:good.Len()-1], {0, 1, 0, 0}} {
		if v, e := readAgentAuth(bytes.NewReader(raw), h); e == nil || len(v.Token) != 0 {
			t.Fatal("bad secret frame")
		}
	}
	if writeAgentAuth(shortWriter{}, a) == nil {
		t.Fatal("short auth write accepted")
	}
	for _, mode := range []string{"domain", "nonce", "policy", "request", "provider", "raw-key"} {
		bad := a
		bad.Token = append([]byte(nil), a.Token...)
		switch mode {
		case "domain":
			bad.Kind = protocol
		case "nonce":
			bad.Nonce = strings.Repeat("d", 32)
		case "policy":
			bad.PolicySHA256 = strings.Repeat("d", 64)
		case "request":
			bad.RequestSHA256 = strings.Repeat("d", 64)
		case "provider":
			bad.Provider = "project-vault"
		case "raw-key":
			bad.Token = bytes.Repeat([]byte{'a'}, 32)
		}
		var encoded bytes.Buffer
		if writeAgentAuth(&encoded, bad) != nil {
			t.Fatal("synthetic encode")
		}
		if v, e := readAgentAuth(&encoded, h); e == nil || len(v.Token) != 0 {
			t.Fatal("wrong auth binding admitted", mode)
		}
		clear(bad.Token)
	}
}
