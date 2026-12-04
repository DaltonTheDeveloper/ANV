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

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func onlineWorkPlanArgs(t *testing.T) []string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "missing-input-parent")
	return []string{"--remote-worker", filepath.Join(base, "remote.json"), strings.Repeat("a", 64),
		"agent-work", filepath.Join(base, "agent.json"), strings.Repeat("b", 64),
		"project-work-changes", filepath.Join(base, "owner.pub"), filepath.Join(base, "snapshot"), strings.Repeat("c", 64),
		"sha256:" + strings.Repeat("d", 64), filepath.Join(base, "changes.json"), strings.Repeat("e", 64), filepath.Join(base, "new.patch")}
}

func TestOwnerOnlineWorkPlanStaticExactReentry(t *testing.T) {
	args := onlineWorkPlanArgs(t)
	// None of the referenced inputs or even their parent exists. Saving and
	// decoding must not inspect credentials, profiles or project authority.
	file, digest, raw := savePreflightPlan(t, args)
	plan, e := decodeOwnerWorkPlan(raw, digest)
	if e != nil || plan.Kind != "anv-online-reviewed-work-1" || !reflect.DeepEqual(plan.Args, args) {
		t.Fatal("online domain or literal arguments changed", e)
	}
	if _, e := os.Lstat(filepath.Dir(args[1])); !os.IsNotExist(e) {
		t.Fatal("static save allocated an input parent", e)
	}
	input := workPlanNoRead{}
	var output bytes.Buffer
	ctx := context.WithValue(context.Background(), struct{}{}, "same caller context")
	sentinel := errors.New("existing dispatcher refusal")
	calls := 0
	execute := func(got context.Context, argv []string, in io.Reader, out io.Writer) error {
		calls++
		if got != ctx || !reflect.DeepEqual(argv, args) || in != input || out != &output {
			t.Fatal("saved intent changed dispatcher arguments, context or IO")
		}
		return sentinel
	}
	for repeat := 1; repeat <= 2; repeat++ {
		if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, digest}, input, &output, execute); e != sentinel || calls != repeat {
			t.Fatal("not an exact single dispatcher reentry", e, calls)
		}
	}
	if output.Len() != 0 {
		t.Fatal("plan layer manufactured a result")
	}
	// The previous offline format is byte-for-byte unchanged, including its
	// domain and field order; the expectation does not reuse workPlanKind.
	offline := syntheticWorkPlanArgs(t, "work-changes")
	encodedArgs, e := json.Marshal(offline)
	if e != nil {
		t.Fatal(e)
	}
	want := append([]byte(`{"version":1,"kind":"anv-offline-reviewed-work-1","args":`), encodedArgs...)
	want = append(want, '}')
	got, e := encodeOwnerWorkPlan(offline)
	if e != nil || !bytes.Equal(got, want) {
		t.Fatal("offline canonical bytes changed", e)
	}
}

func TestOwnerOnlineWorkPlanClosedGrammarAndDomains(t *testing.T) {
	valid := onlineWorkPlanArgs(t)
	variants := map[string][]string{
		"short": valid[:13], "extra": append(append([]string{}, valid...), "/arbitrary/program"),
		"local-online": append([]string{"--runtime-state", filepath.Join(t.TempDir(), "state")}, valid[3:]...),
		"outer-state":  append([]string{"--runtime-state", filepath.Join(t.TempDir(), "state")}, valid...),
		"outer-key":    append([]string{"--key-file", filepath.Join(t.TempDir(), "key")}, valid...),
		"nested":       append([]string{"work-plan", filepath.Join(t.TempDir(), "nested")}, valid...),
	}
	for _, index := range []int{0, 3, 6} {
		for _, value := range []string{"work-recover", "remote-work", "project-work-changes-pty", "agent-auth-import"} {
			args := append([]string{}, valid...)
			args[index] = value
			variants[value+"-"+string(rune('a'+index))] = args
		}
	}
	for _, index := range []int{1, 4, 7, 8, 11, 13} {
		for label, value := range map[string]string{"relative": "relative", "unclean": filepath.Dir(valid[index]) + string(filepath.Separator) + "." + string(filepath.Separator) + filepath.Base(valid[index]), "long": string(filepath.Separator) + strings.Repeat("x", 4096), "nul": valid[index] + "\x00", "utf8": string([]byte{255})} {
			args := append([]string{}, valid...)
			args[index] = value
			variants[label+"-"+string(rune('a'+index))] = args
		}
	}
	for _, index := range []int{2, 5, 9, 12} {
		for label, value := range map[string]string{"short-digest": "a", "upper-digest": strings.Repeat("A", 64), "nonhex": strings.Repeat("z", 64)} {
			args := append([]string{}, valid...)
			args[index] = value
			variants[label+"-"+string(rune('a'+index))] = args
		}
	}
	for _, image := range []string{"latest", strings.Repeat("d", 64), "sha256:" + strings.Repeat("D", 64), "sha256:sha256:" + strings.Repeat("d", 64)} {
		args := append([]string{}, valid...)
		args[10] = image
		variants[image] = args
	}
	for name, args := range variants {
		t.Run(name, func(t *testing.T) {
			if _, e := encodeOwnerWorkPlan(args); e == nil {
				t.Fatal("unsupported online intent accepted")
			}
		})
	}
	raw, e := encodeOwnerWorkPlan(valid)
	if e != nil {
		t.Fatal(e)
	}
	mutants := [][]byte{
		bytes.Replace(raw, []byte(onlineWorkPlanKind), []byte(workPlanKind), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"auth":"not-allowed"`), 1),
		append(append([]byte{}, raw...), '\n'),
		append(append([]byte{}, raw...), []byte(`{}`)...),
	}
	offline, e := encodeOwnerWorkPlan(syntheticWorkPlanArgs(t, "work-changes"))
	if e != nil {
		t.Fatal(e)
	}
	mutants = append(mutants, bytes.Replace(offline, []byte(workPlanKind), []byte(onlineWorkPlanKind), 1))
	for i, raw := range mutants {
		if _, e := decodeOwnerWorkPlan(raw, workPlanDigest(raw)); e == nil {
			t.Fatal("coherently rehashed foreign/noncanonical kind accepted", i)
		}
	}
	if _, e := decodeOwnerWorkPlan(raw, strings.Repeat("0", 64)); e == nil {
		t.Fatal("external digest not enforced")
	}
}

func TestOwnerOnlineWorkPlanCheckAndDispatcherRefuseWithoutResult(t *testing.T) {
	args := onlineWorkPlanArgs(t)
	file, digest, raw := savePreflightPlan(t, args)
	var output bytes.Buffer
	never := func(context.Context, []string, io.Reader, io.Writer) error {
		t.Fatal("online check invoked execution")
		return nil
	}
	if e := runOwnerWorkPlanUsing(context.Background(), []string{"work-plan-check", file, digest}, workPlanNoRead{}, &output, never); !errors.Is(e, stage.Err) || output.Len() != 0 {
		t.Fatal("online check claimed public-input or capability success", e)
	}
	if e := checkOwnerWorkPlan(context.Background(), ownerWorkPlan{1, onlineWorkPlanKind, nil}, &output); !errors.Is(e, stage.Err) {
		t.Fatal("online refusal did not precede argument/input processing", e)
	}
	// This goes through the production run -> work-run -> run route. Its
	// missing current agent profile must still refuse and cannot publish files.
	if e := run(context.Background(), []string{"work-run", file, digest}, workPlanNoRead{}, &output); !errors.Is(e, stage.Err) || output.Len() != 0 {
		t.Fatal("real dispatcher bypassed current owner inputs", e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := runOwnerWorkPlanUsing(ctx, []string{"work-run", file, digest}, workPlanNoRead{}, &output, never); e == nil {
		t.Fatal("canceled intent dispatched")
	}
	if got, e := os.ReadFile(file); e != nil || !bytes.Equal(got, raw) {
		t.Fatal("refusal changed the saved intent", e)
	}
	if _, e := os.Lstat(args[13]); !os.IsNotExist(e) {
		t.Fatal("refusal created a patch", e)
	}
}
