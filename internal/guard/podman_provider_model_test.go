package guard

// Synthetic metadata tests only. No provider operation or native action barrier
// is exercised here. Provider-mode records remain ineligible for cleanup.
import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func v2ProviderMetadata(t *testing.T) (string, *v2Journal) {
	t.Helper()
	dir, j := newV2Fixture(t)
	v2Emit(t, j, "provider-gates-begin", "volume-start", "volume-ack", "container-start", "container-ack", "start-begin")
	l := retirementTestLocator()
	if j.appendNativeStart(v2TestParent(), &l) != nil || !j.state.provider || len(j.records) != 8 {
		t.Fatal("provider metadata fixture")
	}
	return dir, j
}

func v2ProviderExecMetadata(t *testing.T, j *v2Journal, id string) {
	t.Helper()
	v2Emit(t, j, "exec-create-begin")
	if j.state.pending != "exec-create" || j.state.execution != "" || j.appendExecCreated(id) != nil || j.state.execution != id || j.state.pending != "exec-created" {
		t.Fatal("created receipt became started/terminal metadata")
	}
	v2Emit(t, j, "exec-start-begin")
	if j.state.pending != "exec-start" || j.state.execution != id {
		t.Fatal("start intent lost exact execution")
	}
	v2Emit(t, j, "exec-terminal-ack")
	if j.state.pending != "" || j.state.execution != "" {
		t.Fatal("terminal metadata did not close pending execution")
	}
}

func TestV2ProviderProtocolMetadataAndLegacyExclusion(t *testing.T) {
	dir, j := v2ProviderMetadata(t)
	v2ProviderExecMetadata(t, j, strings.Repeat("d", 64))
	v2Emit(t, j, "pause-begin", "pause-ack", "unpause-begin", "unpause-ack")
	v2ProviderExecMetadata(t, j, strings.Repeat("e", 64))
	if len(j.state.executions) != 2 || len(j.records) != 20 {
		t.Fatal("history count")
	}
	for _, raw := range j.records {
		var record v2Record
		if json.Unmarshal(raw, &record) != nil {
			t.Fatal("record")
		}
		if bytes.Contains(raw, []byte(`"execution_id"`)) != (record.Kind == "exec-create-ack") {
			t.Fatal("execution receipt leaked into other records")
		}
		for _, forbidden := range []string{"argv", "input", "stdout", "stderr", "password"} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Fatal("journal contains command/value field")
			}
		}
	}
	j.close()
	loaded, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal("reopen exact metadata", e)
	}
	defer loaded.close()
	if !loaded.recovered || !loaded.state.provider || len(loaded.state.executions) != 2 || loaded.state.retirement == nil {
		t.Fatal("metadata lost on replay")
	}
	if loaded.append("exec-create-begin", "", nil) == nil || loaded.poisoned {
		t.Fatal("recovered metadata resumed execution")
	}
	for _, kind := range []string{"provider-gates-begin", "exec-create-begin", "exec-start-begin", "exec-terminal-ack"} {
		t.Run("legacy/"+kind, func(t *testing.T) {
			_, old := newV2Fixture(t)
			v2Starting(t, old)
			l := retirementTestLocator()
			if old.appendNativeStart(v2TestParent(), &l) != nil || old.state.provider {
				t.Fatal("legacy locator fixture")
			}
			if old.append(kind, "", nil) == nil || !old.poisoned || old.state.provider {
				t.Fatal("retrospective locator upgraded to provider protocol")
			}
		})
	}
}

func TestV2ProviderProtocolClosedTransitions(t *testing.T) {
	l := retirementTestLocator()
	b := l.Binding
	base := v2JournalState{phase: "running", cid: l.CID, provider: true, retirement: &l, parent: v2TestParent()}
	id := strings.Repeat("d", 64)
	steps := []v2Record{{Kind: "exec-create-begin"}, {Kind: "exec-create-ack", Execution: id}, {Kind: "exec-start-begin"}, {Kind: "exec-terminal-ack"}}
	states := []v2JournalState{base}
	for _, record := range steps {
		s, e := applyV2Record(states[len(states)-1], record, b)
		if e != nil {
			t.Fatal("model positive", record.Kind, e)
		}
		states = append(states, s)
	}
	for stateIndex, state := range states[:4] {
		for _, kind := range []string{"provider-gates-begin", "exec-create-begin", "exec-create-ack", "exec-start-begin", "exec-terminal-ack", "exec-begin", "exec-ack", "pause-begin", "unpause-begin", "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done"} {
			r := v2Record{Kind: kind}
			if kind == "exec-create-ack" {
				r.Execution = id
			}
			_, e := applyV2Record(state, r, b)
			valid := kind == steps[stateIndex].Kind || stateIndex == 0 && kind == "pause-begin"
			if (e == nil) != valid {
				t.Fatalf("state%d kind%s validity mismatch", stateIndex, kind)
			}
		}
	}
	for _, r := range []v2Record{
		{Kind: "exec-create-ack"},
		{Kind: "exec-create-ack", Execution: "short"},
		{Kind: "exec-create-ack", Execution: strings.Repeat("D", 64)},
		{Kind: "exec-create-ack", Execution: id, CID: l.CID},
		{Kind: "exec-create-ack", Execution: id, Parent: v2TestParent()},
		{Kind: "exec-create-ack", Execution: id, Retirement: &l},
		{Kind: "exec-create-ack", Execution: id, Intent: &v2Intent{}},
	} {
		if _, e := applyV2Record(states[1], r, b); e == nil {
			t.Fatal("invalid receipt metadata accepted")
		}
	}
	for i, r := range steps {
		if r.Kind == "exec-create-ack" {
			continue
		}
		r.Execution = id
		if _, e := applyV2Record(states[i], r, b); e == nil {
			t.Fatal("receipt in non-create-ACK record")
		}
	}
	for _, seq := range []int{0, 2, 127} {
		if _, e := applyV2Record(v2JournalState{phase: "intent"}, v2Record{Kind: "provider-gates-begin", Sequence: seq}, b); e == nil {
			t.Fatal("marker outside exact first post-intent slot")
		}
	}
	for _, kind := range []string{"exec-create-begin", "exec-create-ack", "exec-start-begin", "exec-terminal-ack"} {
		legacy := base
		legacy.provider = false
		if _, e := applyV2Record(legacy, v2Record{Kind: kind, Execution: id}, b); e == nil {
			t.Fatal("new protocol accepted in legacy history")
		}
	}
	noLocator := base
	noLocator.retirement = nil
	if _, e := applyV2Record(noLocator, steps[0], b); e == nil {
		t.Fatal("exec without recorded native locator")
	}
	// New state must not alias history slices. Reusing an old receipt is refused.
	next, e := applyV2Record(states[4], steps[0], b)
	if e != nil {
		t.Fatal("next begin")
	}
	if _, e := applyV2Record(next, steps[1], b); e == nil {
		t.Fatal("execution ID reused")
	}
	r := steps[1]
	r.Execution = strings.Repeat("e", 64)
	next, e = applyV2Record(next, r, b)
	if e != nil || len(next.executions) != 2 || len(states[4].executions) != 1 {
		t.Fatal("copy-on-ACK execution history")
	}
	next.executions[0] = strings.Repeat("f", 64)
	if states[4].executions[0] != id {
		t.Fatal("new history mutated prior state")
	}
}

func TestV2ProviderProtocolCanonicalReceiptsAndBudget(t *testing.T) {
	r := v2Record{Domain: v2JournalDomain, Sequence: 9, File: "unix:77:109", PreviousFile: "unix:77:108", PreviousSHA: strings.Repeat("a", 64), Kind: "exec-create-ack", Execution: strings.Repeat("d", 64)}
	raw, _ := json.Marshal(r)
	if _, e := parseV2Record(raw, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e != nil {
		t.Fatal("canonical receipt", e)
	}
	for _, replacement := range []string{`null`, `false`, `17`, `[]`, `{}`, `""`} {
		bad := bytes.Replace(raw, []byte(`"`+r.Execution+`"`), []byte(replacement), 1)
		if _, e := parseV2Record(bad, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e == nil {
			t.Fatal("noncanonical receipt accepted", replacement)
		}
	}
	for _, extra := range []string{`,"execution_id":"` + r.Execution + `"}`, `,"execution\u005fid":"` + r.Execution + `"}`, `,"argv":[]}`} {
		bad := append(append([]byte(nil), raw[:len(raw)-1]...), []byte(extra)...)
		if _, e := parseV2Record(bad, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e == nil {
			t.Fatal("duplicate/unknown key accepted")
		}
	}
	if !v2BudgetAllows(119, "exec-create-begin") || v2BudgetAllows(120, "exec-create-begin") || !v2BudgetAllows(121, "exec-start-begin") || v2BudgetAllows(122, "exec-start-begin") {
		t.Fatal("four-record reservation lost")
	}
	_, j := v2ProviderMetadata(t)
	for n := 0; n < 28; n++ {
		v2ProviderExecMetadata(t, j, fmt.Sprintf("%064x", n+1))
	}
	if len(j.records) != 120 || j.append("exec-create-begin", "", nil) == nil || !j.blocked || j.poisoned || j.state.pending != "" || !j.current() {
		t.Fatal("capacity block consumed pending action or poisoned valid prefix")
	}
}

func TestV2ProviderProtocolPublicationFailureAndNoCleanup(t *testing.T) {
	for _, fault := range []string{"open", "short", "write", "sync", "close", "directory", "revalidation"} {
		t.Run(fault, func(t *testing.T) {
			dir, j := v2ProviderMetadata(t)
			v2Emit(t, j, "exec-create-begin")
			fail := errors.New("synthetic execution receipt publication failure")
			switch fault {
			case "open":
				j.ops.open = func(*os.Root, string, int, os.FileMode) (*os.File, error) { return nil, fail }
			case "short":
				j.ops.write = func(f *os.File, b []byte) (int, error) { return f.Write(b[:len(b)/2]) }
			case "write":
				j.ops.write = func(*os.File, []byte) (int, error) { return 0, fail }
			case "sync":
				j.ops.sync = func(*os.File) error { return fail }
			case "close":
				j.ops.close = func(f *os.File) error { f.Close(); return fail }
			case "directory":
				j.ops.directory = func(*os.Root) error { return fail }
			case "revalidation":
				j.ops.directory = func(root *os.Root) error {
					return root.WriteFile(j.recordName(0), []byte("synthetic corrupt prefix"), 0600)
				}
			}
			if j.appendExecCreated(strings.Repeat("d", 64)) == nil || !j.poisoned || j.state.execution != "" || j.state.pending != "exec-create" || len(j.records) != 9 {
				t.Fatal("failed publication promoted receipt")
			}
			for _, kind := range []string{"exec-start-begin", "exec-terminal-ack", "pause-begin", "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done"} {
				if j.append(kind, "", nil) == nil {
					t.Fatal("poisoned prefix admitted later event", kind)
				}
			}
			j.close()
			if loaded, e := loadV2Journal(dir, v2TestBinding()); e == nil {
				loaded.close()
				t.Fatal("partial/poisoned receipt reopened")
			}
		})
	}
	for _, kind := range []string{"container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done"} {
		t.Run("no-barrier/"+kind, func(t *testing.T) {
			_, j := v2ProviderMetadata(t)
			if j.append(kind, "", nil) == nil || !j.poisoned {
				t.Fatal("provider metadata supplied cleanup/completion authority")
			}
		})
	}
	t.Run("complete-visible-after-failed-return", func(t *testing.T) {
		dir, j := v2ProviderMetadata(t)
		v2Emit(t, j, "exec-create-begin")
		j.ops.sync = func(*os.File) error { j.base.close(); return errors.New("synthetic sync/root loss") }
		id := strings.Repeat("d", 64)
		if j.appendExecCreated(id) == nil || !j.poisoned || j.state.execution != "" {
			t.Fatal("failed return promoted receipt")
		}
		j.close()
		if _, e := os.Lstat(filepath.Join(dir, j.prefix()+"poison")); !os.IsNotExist(e) {
			t.Fatal("poison-unavailable control")
		}
		loaded, e := loadV2Journal(dir, v2TestBinding())
		if e != nil {
			t.Fatal("visible complete metadata", e)
		}
		defer loaded.close()
		if !loaded.recovered || loaded.state.execution != id || loaded.state.pending != "exec-created" || loaded.append("exec-start-begin", "", nil) == nil {
			t.Fatal("complete claim resumed execution")
		}
		if loaded.append("container-remove-begin", "", nil) == nil {
			t.Fatal("complete claim admitted cleanup without barrier")
		}
	})
}
