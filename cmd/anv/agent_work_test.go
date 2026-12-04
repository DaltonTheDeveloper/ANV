package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func onlineTestDigest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

func writeOnlineFixture(t *testing.T, name string, raw []byte) {
	t.Helper()
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("private synthetic input", e)
	}
	n, we := f.Write(raw)
	ce := f.Close()
	if n != len(raw) || we != nil || ce != nil {
		t.Fatal("synthetic input write")
	}
}

func onlineProfileFixture(t *testing.T, image string) (profile, auth, policy, state string, args []string) {
	t.Helper()
	owner := filepath.Join(t.TempDir(), "owner")
	if e := securefs.MkdirPrivate(owner); e != nil {
		t.Fatal(e)
	}
	auth = filepath.Join(owner, "limited-provider.key")
	policy = filepath.Join(owner, "policy.json")
	profile = filepath.Join(owner, "agent.json")
	state = filepath.Join(owner, "runtime")
	if e := securefs.MkdirPrivate(state); e != nil {
		t.Fatal(e)
	}
	token := []byte("sk-synthetic-limited-account-only")
	writeOnlineFixture(t, auth, token)
	raw, e := json.Marshal(guard.OnlinePolicy{Kind: guard.OnlinePolicyKind, Destinations: []guard.OnlineDestination{{Host: "api.openai.com", Addresses: []string{"1.1.1.1"}, Port: 443}}})
	if e != nil {
		t.Fatal(e)
	}
	writeOnlineFixture(t, policy, raw)
	args = []string{"agent-profile", profile, "codex", auth, onlineTestDigest(token), policy, onlineTestDigest(raw), image, "Edit the synthetic app and run its test.", "--separate-limited-account"}
	return
}

func TestOnlineAgentProfileExplicitPrivateInputsAndClosedGrammar(t *testing.T) {
	profile, auth, policy, _, args := onlineProfileFixture(t, "sha256:"+strings.Repeat("a", 64))
	beforeAuth, _ := os.ReadFile(auth)
	beforePolicy, _ := os.ReadFile(policy)
	for _, bad := range [][]string{args[:len(args)-1], append(append([]string{}, args...), "extra")} {
		if e := run(context.Background(), bad, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("open profile grammar")
		}
	}
	var out bytes.Buffer
	if e := run(context.Background(), args, workPlanNoRead{}, &out); e != nil {
		t.Fatal("explicit profile", e)
	}
	raw, e := os.ReadFile(profile)
	if e != nil {
		t.Fatal(e)
	}
	if out.String() != onlineTestDigest(raw)+"\n" || bytes.Contains(raw, beforeAuth) {
		t.Fatal("profile digest or credential disclosure")
	}
	p, e := decodeOnlineAgentProfile(raw, strings.TrimSpace(out.String()))
	if e != nil || p.Agent != "codex" || p.AuthPurpose != separateAgentAuthPurpose {
		t.Fatal("profile binding")
	}
	if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
		t.Fatal("profile overwrite")
	}
	afterAuth, _ := os.ReadFile(auth)
	afterPolicy, _ := os.ReadFile(policy)
	afterProfile, _ := os.ReadFile(profile)
	if !bytes.Equal(beforeAuth, afterAuth) || !bytes.Equal(beforePolicy, afterPolicy) || !bytes.Equal(raw, afterProfile) {
		t.Fatal("owner inputs changed")
	}
}

func TestOnlineAgentProfileRefusesUnapprovedAgentPolicyAndAuth(t *testing.T) {
	for _, mode := range []string{"claude", "generic", "purpose", "auth-digest", "policy-digest", "policy-kind", "policy-unknown", "token-newline", "key-document", "raw-key", "task-token", "reserved-task", "image"} {
		t.Run(mode, func(t *testing.T) {
			profile, auth, policy, _, args := onlineProfileFixture(t, "sha256:"+strings.Repeat("a", 64))
			switch mode {
			case "claude", "generic":
				args[2] = mode
			case "purpose":
				args[9] = "--use-project-vault"
			case "auth-digest":
				args[4] = strings.Repeat("0", 64)
			case "policy-digest":
				args[6] = strings.Repeat("0", 64)
			case "image":
				args[7] = "latest"
			case "task-token":
				b, _ := os.ReadFile(auth)
				args[8] = string(b)
			case "reserved-task":
				args[8] = "ANV_ONLINE_CAPABILITY"
			case "token-newline":
				b := []byte("sk-synthetic\n")
				if e := os.WriteFile(auth, b, 0600); e != nil {
					t.Fatal(e)
				}
				args[4] = onlineTestDigest(b)
			case "key-document", "raw-key":
				b := []byte(`{"kind":"anv-remote-worker-transport-key-1","seed":"synthetic-not-a-real-key"}`)
				if mode == "raw-key" {
					b = bytes.Repeat([]byte{'a'}, 32)
				}
				if e := os.WriteFile(auth, b, 0600); e != nil {
					t.Fatal(e)
				}
				args[4] = onlineTestDigest(b)
			default:
				b, _ := os.ReadFile(policy)
				if mode == "policy-kind" {
					b = bytes.Replace(b, []byte(guard.OnlinePolicyKind), []byte("unapproved-policy"), 1)
				} else {
					b = append(b[:len(b)-1], []byte(`,"unknown":true}`)...)
				}
				if e := os.WriteFile(policy, b, 0600); e != nil {
					t.Fatal(e)
				}
				args[6] = onlineTestDigest(b)
			}
			var out bytes.Buffer
			if e := run(context.Background(), args, workPlanNoRead{}, &out); e == nil || out.Len() != 0 {
				t.Fatal("unapproved profile admitted")
			}
			if _, e := os.Lstat(profile); !os.IsNotExist(e) {
				t.Fatal("refusal created profile")
			}
		})
	}
}

func TestOnlineAgentWorkSignedDispatchAndFinalAuthority(t *testing.T) {
	for _, mode := range []string{"success", "image", "bad-profile-digest", "backend-refusal", "cancel", "replace-auth", "replace-policy", "replace-profile", "changed-public", "token-output", "token-file"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			profile, auth, policy, state, create := onlineProfileFixture(t, f.args[4])
			var profileOut bytes.Buffer
			if e := run(context.Background(), create, workPlanNoRead{}, &profileOut); e != nil {
				t.Fatal(e)
			}
			args := append([]string{"agent-work", profile, strings.TrimSpace(profileOut.String())}, f.args[:len(f.args)-2]...)
			if len(args) != 11 {
				t.Fatal("fixture grammar")
			}
			if mode == "image" {
				args[7] = "sha256:" + strings.Repeat("b", 64)
			}
			if mode == "bad-profile-digest" {
				args[2] = strings.Repeat("0", 64)
			}
			original := []byte("PROJECT_KEY=synthetic-original-never-selected\n")
			if e := os.WriteFile(filepath.Join(f.source, ".env"), original, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			ops := onlineAgentOperations{platform: func() error { return nil }, work: func(c context.Context, actualState, image string, files map[string][]byte, candidates, argv []string, p guard.OnlinePolicy, a guard.LimitedProviderAuth) (guard.OnlineWorkResult, error) {
				calls++
				if actualState != state || image != create[7] || len(argv) != 3 || argv[0] != codexAgentEntrypoint || argv[1] != "--task" || argv[2] != create[8] || a.Purpose != separateAgentAuthPurpose || a.Provider != "openai-codex" || string(a.Token) != "sk-synthetic-limited-account-only" || guard.ValidateOnlinePolicy(p) != nil {
					t.Fatal("closed backend dispatch")
				}
				for name, data := range files {
					if name == ".env" || bytes.Contains(data, original) || bytes.Contains(data, a.Token) {
						t.Fatal("private data entered public workspace")
					}
				}
				for _, arg := range argv {
					if bytes.Contains([]byte(arg), a.Token) {
						t.Fatal("credential in argv")
					}
				}
				files["main.txt"] = []byte("after\n")
				delete(files, "gone.txt")
				files["new.txt"] = []byte("created\n")
				switch mode {
				case "backend-refusal":
					return guard.OnlineWorkResult{}, &guard.OnlineRefusal{Transaction: strings.Repeat("a", 32)}
				case "cancel":
					cancel()
				case "replace-auth", "replace-policy", "replace-profile":
					name := auth
					if mode == "replace-policy" {
						name = policy
					}
					if mode == "replace-profile" {
						name = profile
					}
					b, _ := os.ReadFile(name)
					if e := os.Rename(name, name+".retained"); e != nil {
						t.Fatal(e)
					}
					writeOnlineFixture(t, name, b)
				case "changed-public":
					if e := os.WriteFile(f.public, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
						t.Fatal(e)
					}
				case "token-output":
					return guard.OnlineWorkResult{Files: files, Stdout: append([]byte{}, a.Token...), ExitCode: 0}, nil
				case "token-file":
					files["new.txt"] = append([]byte{}, a.Token...)
				}
				return guard.OnlineWorkResult{Files: files, Stdout: []byte("ANV_SYNTHETIC_AGENT_TESTED\n"), ExitCode: 0}, nil
			}}
			var out bytes.Buffer
			e := runOnlineAgentWorkUsing(ctx, args, &out, state, ops)
			if mode == "success" {
				if e != nil {
					t.Fatal(e)
				}
				b, e := os.ReadFile(f.patch)
				if e != nil || !bytes.Contains(b, []byte("+after")) || !bytes.Contains(b, []byte("+created")) {
					t.Fatal("reviewed patch")
				}
			} else {
				if e == nil {
					t.Fatal("refusal produced success")
				}
				if _, e := os.Lstat(f.patch); !os.IsNotExist(e) {
					t.Fatal("refusal produced patch")
				}
			}
			if (mode == "image" || mode == "bad-profile-digest") && calls != 0 {
				t.Fatal("invalid input reached backend")
			}
			if mode != "image" && mode != "bad-profile-digest" && calls != 1 {
				t.Fatal("work did not execute exactly once")
			}
			after, _ := os.ReadFile(filepath.Join(f.source, ".env"))
			if !bytes.Equal(after, original) {
				t.Fatal("original environment changed")
			}
		})
	}
}

func TestOnlineAgentWorkRefusesBeforeAuthOnUnsupportedPlatform(t *testing.T) {
	f := newChangeWorkFixture(t, true, false, false)
	args := append([]string{"agent-work", filepath.Join(f.base, "missing-profile"), strings.Repeat("a", 64)}, f.args[:len(f.args)-2]...)
	sentinel := errors.New("synthetic unsupported platform")
	called := false
	ops := onlineAgentOperations{platform: func() error { called = true; return sentinel }, work: func(context.Context, string, string, map[string][]byte, []string, []string, guard.OnlinePolicy, guard.LimitedProviderAuth) (guard.OnlineWorkResult, error) {
		t.Fatal("backend invoked")
		return guard.OnlineWorkResult{}, nil
	}}
	if e := runOnlineAgentWorkUsing(context.Background(), args, io.Discard, filepath.Join(f.base, "runtime"), ops); !called || !errors.Is(e, sentinel) {
		t.Fatal("platform fence ordering")
	}
}

func TestRemoteOnlineAgentAuthIsLazySingleUseAndTransportBound(t *testing.T) {
	for _, mode := range []string{"success", "server-refusal-before-auth", "double-auth", "no-auth", "changed-transport", "changed-auth"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			profile, auth, _, _, create := onlineProfileFixture(t, f.args[4])
			var profileOut bytes.Buffer
			if e := run(context.Background(), create, workPlanNoRead{}, &profileOut); e != nil {
				t.Fatal(e)
			}
			args := append([]string{"agent-work", profile, strings.TrimSpace(profileOut.String())}, f.args[:len(f.args)-2]...)
			if mode == "server-refusal-before-auth" {
				if e := os.Rename(auth, auth+".retained"); e != nil {
					t.Fatal(e)
				}
			}
			current, called := true, false
			sentinel := errors.New("synthetic server denied explicit online capability")
			ops := onlineAgentOperations{platform: func() error { return nil }, current: func() bool { return current }}
			ops.remote = func(_ context.Context, state, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error)) (guard.OnlineWorkResult, error) {
				called = true
				if state != "" {
					t.Fatal("host state leaked into remote work")
				}
				if mode == "server-refusal-before-auth" {
					return guard.OnlineWorkResult{}, sentinel
				}
				if mode != "no-auth" {
					credential, e := readAuth()
					if e != nil {
						t.Fatal("authorized single callback", e)
					}
					defer clear(credential.Token)
					if string(credential.Token) != "sk-synthetic-limited-account-only" {
						t.Fatal("provider auth mismatch")
					}
					if mode == "double-auth" {
						if _, e = readAuth(); e == nil {
							t.Fatal("repeated auth callback")
						}
					}
					if mode == "changed-auth" {
						raw, _ := os.ReadFile(auth)
						if e := os.Rename(auth, auth+".retained"); e != nil {
							t.Fatal(e)
						}
						writeOnlineFixture(t, auth, raw)
					}
				}
				if mode == "changed-transport" {
					current = false
				}
				files["main.txt"] = []byte("after\n")
				delete(files, "gone.txt")
				files["new.txt"] = []byte("created\n")
				return guard.OnlineWorkResult{Files: files, Stdout: []byte("REMOTE_CODEX_TESTED\n"), ExitCode: 0}, nil
			}
			e := runOnlineAgentWorkUsing(context.Background(), args, &bytes.Buffer{}, "", ops)
			if !called {
				t.Fatal("remote route not reached")
			}
			if mode == "success" {
				if e != nil {
					t.Fatal(e)
				}
				if _, e := os.ReadFile(f.patch); e != nil {
					t.Fatal("remote patch", e)
				}
			} else {
				if e == nil {
					t.Fatal("remote refusal yielded success")
				}
				if _, e := os.Lstat(f.patch); !os.IsNotExist(e) {
					t.Fatal("remote refusal yielded patch")
				}
			}
			if mode == "server-refusal-before-auth" && !errors.Is(e, sentinel) {
				t.Fatal("provider file opened before server capability refusal")
			}
		})
	}
}

func TestRemoteOnlineAgentSelectorRejectsAuthorityCombinations(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "missing-profile")
	for _, args := range [][]string{
		{"--remote-worker", profile, strings.Repeat("a", 64), "agent-profile"},
		{"--remote-worker", profile, strings.Repeat("a", 64), "--runtime-state", profile, "agent-work"},
		{"--runtime-state", profile, "--remote-worker", profile, strings.Repeat("a", 64), "agent-work"},
		{"--remote-worker", profile, strings.Repeat("a", 64), "remote-work"},
	} {
		if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("mixed remote authority selector")
		}
	}
}
