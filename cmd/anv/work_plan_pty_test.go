package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/ownerterminal"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func onlinePTYWorkPlanArgs(t *testing.T) []string {
	t.Helper()
	args := onlineWorkPlanArgs(t)
	args[3], args[6] = "agent-work-pty", "project-work-changes-pty"
	return args
}

func TestOwnerOnlinePTYWorkPlanStaticSaveExactReentry(t *testing.T) {
	args := onlinePTYWorkPlanArgs(t)
	file, digest, raw := savePreflightPlan(t, args)
	plan, e := decodeOwnerWorkPlan(raw, digest)
	if e != nil || plan.Kind != "anv-online-interactive-reviewed-work-1" || !reflect.DeepEqual(plan.Args, args) {
		t.Fatal("interactive intent domain or literal arguments changed", e)
	}
	if _, e := os.Lstat(filepath.Dir(args[1])); !os.IsNotExist(e) {
		t.Fatal("static save opened or created an input parent", e)
	}
	input := workPlanNoRead{}
	var output bytes.Buffer
	ctx := context.WithValue(context.Background(), struct{}{}, "same owner context")
	sentinel := errors.New("existing interactive dispatcher result")
	calls := 0
	execute := func(received context.Context, got []string, in io.Reader, out io.Writer) error {
		calls++
		if received != ctx || !reflect.DeepEqual(got, args) || in != input || out != &output {
			t.Fatal("saved interactive intent replaced arguments, context or IO")
		}
		return sentinel
	}
	for repeat := 1; repeat <= 2; repeat++ {
		if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, digest}, input, &output, execute); e != sentinel || calls != repeat {
			t.Fatal("interactive intent did not make one exact dispatcher reentry", e, calls)
		}
	}
	if output.Len() != 0 {
		t.Fatal("saved intent manufactured session output")
	}
	// The old finite online format retains its literal kind and field order.
	finite := onlineWorkPlanArgs(t)
	encodedArgs, e := json.Marshal(finite)
	if e != nil {
		t.Fatal(e)
	}
	want := append([]byte(`{"version":1,"kind":"anv-online-reviewed-work-1","args":`), encodedArgs...)
	want = append(want, '}')
	if got, e := encodeOwnerWorkPlan(finite); e != nil || !bytes.Equal(got, want) {
		t.Fatal("finite online canonical bytes changed", e)
	}
}

func TestOwnerOnlinePTYWorkPlanClosedDomainAndSelectors(t *testing.T) {
	valid := onlinePTYWorkPlanArgs(t)
	variants := map[string][]string{
		"short": valid[:13], "extra": append(append([]string{}, valid...), "--task"),
		"no-worker":   valid[3:],
		"outer-state": append([]string{"--runtime-state", filepath.Join(t.TempDir(), "state")}, valid...),
		"outer-key":   append([]string{"--key-file", filepath.Join(t.TempDir(), "key")}, valid...),
		"nested":      append([]string{"work-plan", filepath.Join(t.TempDir(), "nested")}, valid...),
	}
	for name, index := range map[string]int{"finite-agent": 3, "finite-changes": 6, "relative-profile": 4, "bad-digest": 5} {
		args := append([]string{}, valid...)
		args[index] = map[string]string{"finite-agent": "agent-work", "finite-changes": "project-work-changes", "relative-profile": "relative", "bad-digest": "invalid"}[name]
		variants[name] = args
	}
	for name, args := range variants {
		t.Run(name, func(t *testing.T) {
			if _, e := encodeOwnerWorkPlan(args); e == nil {
				t.Fatal("mixed, unselected or malformed interactive intent accepted")
			}
		})
	}
	raw, e := encodeOwnerWorkPlan(valid)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{workPlanKind, onlineWorkPlanKind} {
		mutant := bytes.Replace(raw, []byte(onlinePTYWorkPlanKind), []byte(kind), 1)
		if _, e := decodeOwnerWorkPlan(mutant, workPlanDigest(mutant)); e == nil {
			t.Fatal("rehashed finite/offline domain gained a terminal")
		}
	}
	finite, e := encodeOwnerWorkPlan(onlineWorkPlanArgs(t))
	if e != nil {
		t.Fatal(e)
	}
	mutant := bytes.Replace(finite, []byte(onlineWorkPlanKind), []byte(onlinePTYWorkPlanKind), 1)
	if _, e := decodeOwnerWorkPlan(mutant, workPlanDigest(mutant)); e == nil {
		t.Fatal("interactive domain accepted a finite command")
	}
	for _, mutant := range [][]byte{
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"auth":"must-not-exist"`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		append(append([]byte{}, raw...), '\n'),
	} {
		if _, e := decodeOwnerWorkPlan(mutant, workPlanDigest(mutant)); e == nil {
			t.Fatal("interactive plan accepted noncanonical or credential-bearing fields")
		}
	}
}

func TestOwnerOnlinePTYWorkPlanRunsExistingSignedPipeline(t *testing.T) {
	// Synthetic transport/terminal seams exercise saved intent through current
	// signed inputs and final patch publication. This is not native PTY or real
	// provider acceptance, and it executes no returned application code.
	for _, mode := range []string{"success", "finish-refused", "transport-changed", "profile-changed", "readiness-refused"} {
		t.Run(mode, func(t *testing.T) {
			f := newChangeWorkFixture(t, true, false, false)
			profile, auth, _, _, create := onlineProfileFixture(t, f.args[4])
			create[0] = "agent-profile-pty"
			var profileOut bytes.Buffer
			if e := run(context.Background(), create, workPlanNoRead{}, &profileOut); e != nil {
				t.Fatal(e)
			}
			work := append([]string{}, f.args[:len(f.args)-2]...)
			work[0] = "project-work-changes-pty"
			args := append([]string{"--remote-worker", filepath.Join(f.base, "remote.json"), strings.Repeat("a", 64), "agent-work-pty", profile, strings.TrimSpace(profileOut.String())}, work...)
			file, digest, original := savePreflightPlan(t, args)
			if mode == "profile-changed" {
				if e := os.WriteFile(profile, []byte("{}"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "readiness-refused" {
				if e := os.Rename(auth, auth+".retained"); e != nil {
					t.Fatal(e)
				}
			}
			terminal := &agentPTYTestTerminal{}
			if mode == "finish-refused" {
				terminal.finish = func() error { return errors.New("synthetic restore refusal") }
			}
			opened, transported, callbacks := 0, 0, 0
			ops := onlineAgentPTYOperations{
				open: func() (ownerterminal.Session, error) { opened++; return terminal, nil },
				current: func() bool {
					if terminal.finished != 1 {
						t.Fatal("publication checked before terminal Finish")
					}
					return mode != "transport-changed"
				},
			}
			refusal := errors.New("synthetic same-connection readiness refusal")
			ops.remote = func(c context.Context, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error), actual ownerterminal.Session) (map[string][]byte, *int, error) {
				transported++
				if actual != terminal || image != create[7] || !reflect.DeepEqual(argv, []string{codexAgentPTYEntrypoint, "--task", create[8]}) || guard.ValidateOnlinePolicy(policy) != nil {
					t.Fatal("saved intent changed the existing terminal adapter")
				}
				if mode == "readiness-refused" {
					return nil, nil, refusal
				}
				credential, e := readAuth()
				callbacks++
				if e != nil || string(credential.Token) != "sk-synthetic-limited-account-only" {
					t.Fatal("separate single-use provider authentication", e)
				}
				defer clear(credential.Token)
				for _, data := range files {
					if bytes.Contains(data, credential.Token) {
						t.Fatal("authentication entered saved public work")
					}
				}
				files["main.txt"] = []byte("after\n")
				return files, nil, nil
			}
			ctx := context.Background()
			input := workPlanNoRead{}
			var output bytes.Buffer
			execute := func(received context.Context, got []string, in io.Reader, out io.Writer) error {
				if received != ctx || !reflect.DeepEqual(got, args) || in != input || out != &output {
					t.Fatal("saved interactive arguments or IO changed")
				}
				return runOnlineAgentPTYWorkUsing(received, got[3:], out, ops)
			}
			e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, digest}, input, &output, execute)
			if mode == "success" {
				patch, pe := os.ReadFile(f.patch)
				if e != nil || pe != nil || !bytes.Contains(patch, []byte("+after")) || !strings.Contains(output.String(), "guest exit status unverified") {
					t.Fatal("saved interactive intent did not publish a reviewed patch", e, pe)
				}
			} else {
				if e == nil {
					t.Fatal("refused saved session published success")
				}
				if _, pe := os.Lstat(f.patch); !os.IsNotExist(pe) {
					t.Fatal("refused saved session published a patch")
				}
			}
			if mode == "profile-changed" {
				if opened != 0 || transported != 0 || callbacks != 0 || terminal.finished != 0 {
					t.Fatal("saving cached profile authority")
				}
			} else if opened != 1 || transported != 1 || terminal.finished != 1 {
				t.Fatal("saved session bypassed terminal/transport/Finish")
			}
			if mode == "readiness-refused" && (callbacks != 0 || !errors.Is(e, refusal)) {
				t.Fatal("saved session read provider authentication before readiness")
			}
			if saved, re := os.ReadFile(file); re != nil || !bytes.Equal(saved, original) || bytes.Contains(saved, []byte("sk-synthetic-limited-account-only")) {
				t.Fatal("execution changed intent or embedded provider authentication")
			}
		})
	}
}

func TestOwnerOnlinePTYWorkPlanRealDispatchRequiresOwnerTerminal(t *testing.T) {
	f := newChangeWorkFixture(t, true, false, false)
	profile, auth, _, _, create := onlineProfileFixture(t, f.args[4])
	create[0] = "agent-profile-pty"
	var profileOut bytes.Buffer
	if e := run(context.Background(), create, workPlanNoRead{}, &profileOut); e != nil {
		t.Fatal(e)
	}
	work := append([]string{}, f.args[:len(f.args)-2]...)
	work[0] = "project-work-changes-pty"
	args := append([]string{"--remote-worker", filepath.Join(f.base, "remote.json"), strings.Repeat("a", 64), "agent-work-pty", profile, strings.TrimSpace(profileOut.String())}, work...)
	file, digest, _ := savePreflightPlan(t, args)
	if e := os.Rename(auth, auth+".retained"); e != nil {
		t.Fatal(e)
	}
	var output bytes.Buffer
	// Real work-run -> run -> remote PTY dispatch rejects alternate IO before
	// its absent auth file or remote profile can be read or any connection made.
	if e := run(context.Background(), []string{"work-run", file, digest}, workPlanNoRead{}, &output); !errors.Is(e, ownerterminal.Err) || output.Len() != 0 {
		t.Fatal("saved interactive plan bypassed original terminal enrollment", e)
	}
	if e := run(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, &output); !errors.Is(e, stage.Err) || output.Len() != 0 {
		t.Fatal("interactive plan check acquired execution authority", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	never := func(context.Context, []string, io.Reader, io.Writer) error {
		t.Fatal("canceled saved interactive intent dispatched")
		return nil
	}
	if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, digest}, workPlanNoRead{}, &output, never); e == nil {
		t.Fatal("canceled interactive intent accepted")
	}
	if _, e := os.Lstat(f.patch); !os.IsNotExist(e) {
		t.Fatal("refused saved interactive invocation created a patch")
	}
}
