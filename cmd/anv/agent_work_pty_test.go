package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/ownerterminal"
)

type agentPTYTestTerminal struct {
	finished int
	finish   func() error
}

func (*agentPTYTestTerminal) Read(context.Context, []byte) (int, error) { return 0, io.EOF }
func (*agentPTYTestTerminal) Write(_ context.Context, b []byte) (int, error) {
	return len(b), nil
}
func (*agentPTYTestTerminal) Size() (uint16, uint16, error) { return 24, 80, nil }
func (*agentPTYTestTerminal) EnterRaw() error               { return nil }
func (t *agentPTYTestTerminal) Finish() error {
	t.finished++
	if t.finish != nil {
		return t.finish()
	}
	return nil
}

func TestOnlineAgentPTYProfileDomainIsExplicitAndFiniteBytesRemainUnchanged(t *testing.T) {
	for _, interactive := range []bool{false, true} {
		_, auth, _, _, args := onlineProfileFixture(t, "sha256:"+strings.Repeat("a", 64))
		kind := onlineAgentProfileKind
		if interactive {
			args[0], kind = "agent-profile-pty", onlineAgentPTYProfileKind
		}
		var out bytes.Buffer
		if e := run(context.Background(), args, workPlanNoRead{}, &out); e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile(args[1])
		if e != nil {
			t.Fatal(e)
		}
		token, _ := os.ReadFile(auth)
		if out.String() != onlineTestDigest(raw)+"\n" || bytes.Contains(raw, token) {
			t.Fatal("profile digest or secret disclosure")
		}
		if _, e := decodeOnlineAgentProfileForKind(raw, strings.TrimSpace(out.String()), kind); e != nil {
			t.Fatal("explicit domain refused", e)
		}
		other := onlineAgentPTYProfileKind
		if interactive {
			other = onlineAgentProfileKind
		}
		if _, e := decodeOnlineAgentProfileForKind(raw, strings.TrimSpace(out.String()), other); e == nil {
			t.Fatal("profile silently converted execution modes")
		}
		if !interactive {
			quoted := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
			want := `{"kind":"anv-online-codex-profile-1","agent":"codex","auth_purpose":"separate-limited-agent-account","auth_file":` + quoted(args[3]) + `,"auth_sha256":` + quoted(args[4]) + `,"policy_file":` + quoted(args[5]) + `,"policy_sha256":` + quoted(args[6]) + `,"image":` + quoted(args[7]) + `,"task":` + quoted(args[8]) + `}`
			if string(raw) != want {
				t.Fatal("finite canonical profile bytes changed")
			}
		}
	}
	for _, task := range []string{"ANV_ONLINE_CAPABILITY", "ANV_ONLINE_TTY_CAPABILITY", " ANV_ONLINE_TTY_CAPABILITY "} {
		_, _, _, _, args := onlineProfileFixture(t, "sha256:"+strings.Repeat("a", 64))
		args[0], args[8] = "agent-profile-pty", task
		if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("reserved capability task became ordinary interactive authority")
		}
		if _, e := os.Lstat(args[1]); !os.IsNotExist(e) {
			t.Fatal("invalid task created profile")
		}
	}
}

func TestOnlineAgentPTYFinishAndFinalAuthorityWithholdPatch(t *testing.T) {
	for _, mode := range []string{"success", "server-refusal", "no-auth", "double-auth", "status-claim", "finish", "replace-auth", "replace-policy", "replace-profile", "changed-public", "changed-transport", "cancel", "token-file"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			profile, auth, policy, _, create := onlineProfileFixture(t, f.args[4])
			create[0] = "agent-profile-pty"
			var profileOut bytes.Buffer
			if e := run(context.Background(), create, workPlanNoRead{}, &profileOut); e != nil {
				t.Fatal(e)
			}
			work := append([]string{}, f.args[:len(f.args)-2]...)
			work[0] = "project-work-changes-pty"
			args := append([]string{"agent-work-pty", profile, strings.TrimSpace(profileOut.String())}, work...)
			if mode == "server-refusal" {
				if e := os.Rename(auth, auth+".retained"); e != nil {
					t.Fatal(e)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			terminal := &agentPTYTestTerminal{}
			if mode == "finish" {
				terminal.finish = func() error { return errors.New("synthetic restore failure") }
			}
			current, opened, calls, callback := true, 0, 0, 0
			sentinel := errors.New("source-free same-connection readiness refused")
			ops := onlineAgentPTYOperations{
				open: func() (ownerterminal.Session, error) { opened++; return terminal, nil },
				current: func() bool {
					if terminal.finished != 1 {
						t.Fatal("final publication preceded checked Finish")
					}
					return current
				},
			}
			ops.remote = func(c context.Context, image string, files map[string][]byte, candidates, argv []string, policyValue guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error), actual ownerterminal.Session) (map[string][]byte, *int, error) {
				calls++
				if actual != terminal || image != create[7] || len(argv) != 3 || argv[0] != codexAgentPTYEntrypoint || argv[1] != "--task" || argv[2] != create[8] || guard.ValidateOnlinePolicy(policyValue) != nil {
					t.Fatal("interactive backend intent changed")
				}
				if terminal.finished != 0 {
					t.Fatal("terminal finished before transport joined")
				}
				if mode == "server-refusal" {
					return nil, nil, sentinel
				}
				if mode != "no-auth" {
					credential, e := readAuth()
					callback++
					if e != nil || string(credential.Token) != "sk-synthetic-limited-account-only" {
						t.Fatal("single authorized auth callback", e)
					}
					defer clear(credential.Token)
					for _, value := range files {
						if bytes.Contains(value, credential.Token) {
							t.Fatal("auth entered public projection")
						}
					}
					if mode == "double-auth" {
						if _, e := readAuth(); e == nil {
							t.Fatal("repeated provider callback admitted")
						}
					}
					if mode == "token-file" {
						files["new.txt"] = append([]byte{}, credential.Token...)
					}
				}
				files["main.txt"] = []byte("after\n")
				delete(files, "gone.txt")
				if mode != "token-file" {
					files["new.txt"] = []byte("created\n")
				}
				switch mode {
				case "replace-auth", "replace-policy", "replace-profile":
					name := auth
					if mode == "replace-policy" {
						name = policy
					}
					if mode == "replace-profile" {
						name = profile
					}
					raw, e := os.ReadFile(name)
					if e != nil || os.Rename(name, name+".retained") != nil {
						t.Fatal("synthetic replacement setup")
					}
					writeOnlineFixture(t, name, raw)
				case "changed-public":
					if e := os.WriteFile(f.public, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
						t.Fatal(e)
					}
				case "changed-transport":
					current = false
				case "cancel":
					cancel()
				case "status-claim":
					zero := 0
					return files, &zero, nil
				}
				return files, nil, nil
			}
			var out bytes.Buffer
			e := runOnlineAgentPTYWorkUsing(ctx, args, &out, ops)
			if opened != 1 || calls != 1 || terminal.finished != 1 {
				t.Fatal("session/transport/Finish count", opened, calls, terminal.finished)
			}
			if mode == "success" {
				patch, pe := os.ReadFile(f.patch)
				if e != nil || pe != nil || !bytes.Contains(patch, []byte("+after")) || !bytes.Contains(patch, []byte("+created")) || !strings.Contains(out.String(), "guest exit status unverified") || strings.Contains(out.String(), "verified agent exit status") {
					t.Fatal("reviewed interactive patch/status", e, pe)
				}
			} else {
				if e == nil {
					t.Fatal("refused session published success")
				}
				if _, pe := os.Lstat(f.patch); !os.IsNotExist(pe) {
					t.Fatal("refused session published patch")
				}
			}
			if mode == "server-refusal" && (callback != 0 || !errors.Is(e, sentinel)) {
				t.Fatal("provider file read before readiness refusal")
			}
		})
	}
}

func TestOnlineAgentPTYRejectsFiniteProfileAndNonterminalBeforeAuth(t *testing.T) {
	for _, mode := range []string{"finite-profile", "finite-command", "nonterminal", "unsigned"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			profile, auth, _, _, create := onlineProfileFixture(t, f.args[4])
			if mode != "finite-profile" {
				create[0] = "agent-profile-pty"
			}
			var created bytes.Buffer
			if e := run(context.Background(), create, workPlanNoRead{}, &created); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(auth, auth+".retained"); e != nil {
				t.Fatal(e)
			}
			work := append([]string{}, f.args[:len(f.args)-2]...)
			work[0] = "project-work-changes-pty"
			args := append([]string{"agent-work-pty", profile, strings.TrimSpace(created.String())}, work...)
			if mode == "finite-command" {
				args[3] = "project-work-changes"
			}
			if mode == "unsigned" {
				args[6] = strings.Repeat("0", 64)
			}
			opened, called := false, false
			ops := onlineAgentPTYOperations{
				open: func() (ownerterminal.Session, error) { opened = true; return &agentPTYTestTerminal{}, nil },
				remote: func(context.Context, string, map[string][]byte, []string, []string, guard.OnlinePolicy, func() (guard.LimitedProviderAuth, error), ownerterminal.Session) (map[string][]byte, *int, error) {
					called = true
					return nil, nil, guard.Err
				},
				current: func() bool { return true },
			}
			var e error
			if mode == "nonterminal" {
				e = runRemoteOnlineAgentPTYWork(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}, filepath.Join(f.base, "unread-remote-profile"), strings.Repeat("a", 64))
			} else {
				e = runOnlineAgentPTYWorkUsing(context.Background(), args, &bytes.Buffer{}, ops)
			}
			if e == nil || opened || called {
				t.Fatal("invalid mode/selection or nonterminal reached execution")
			}
			if _, e := os.Lstat(f.patch); !os.IsNotExist(e) {
				t.Fatal("refusal created patch")
			}
		})
	}
}

func TestOnlineAgentPTYSavedFinitePlansAndSelectorsRemainClosed(t *testing.T) {
	base := t.TempDir()
	args := []string{"--remote-worker", filepath.Join(base, "remote"), strings.Repeat("a", 64), "agent-work-pty", filepath.Join(base, "agent"), strings.Repeat("b", 64), "project-work-changes-pty", filepath.Join(base, "owner.pub"), filepath.Join(base, "snapshot"), strings.Repeat("c", 64), "sha256:" + strings.Repeat("d", 64), filepath.Join(base, "changes"), strings.Repeat("e", 64), filepath.Join(base, "patch")}
	finite, e := json.Marshal(ownerWorkPlan{1, onlineWorkPlanKind, args})
	if e != nil {
		t.Fatal(e)
	}
	if _, e := decodeOwnerWorkPlan(finite, workPlanDigest(finite)); e == nil {
		t.Fatal("finite saved plan acquired owner terminal authority")
	}
	for _, input := range [][]string{
		args[3:],
		append([]string{"--runtime-state", filepath.Join(base, "state")}, args[3:]...),
		append([]string{"--runtime-state", filepath.Join(base, "state")}, args...),
	} {
		if e := run(context.Background(), input, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("unselected/mixed interactive authority admitted")
		}
	}
}
