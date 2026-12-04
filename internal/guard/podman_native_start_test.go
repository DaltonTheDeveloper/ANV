package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestV2NativeStartGoldenLegacyBytes(t *testing.T) {
	raw, e := os.ReadFile("testdata/podman-v2-legacy-4c772ad.jsonl")
	if e != nil || serviceDigest(raw) != "0c3873ddd86dd645872f838fc0ec57bd644395fb8e9efebbbae303c101cde1c2" {
		t.Fatal("pinned pre-extension fixture changed", e)
	}
	state := v2JournalState{}
	previousFile, previousSHA := "", ""
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
	if len(lines) != 14 {
		t.Fatal("legacy history incomplete")
	}
	for n, line := range lines {
		file := fmt.Sprintf("unix:77:%d", 100+n)
		r, e := parseV2Record(line, file, n, previousFile, previousSHA)
		if e != nil {
			t.Fatal("old canonical bytes rejected", n, e)
		}
		encoded, _ := json.Marshal(r)
		if !bytes.Equal(line, encoded) || r.Retirement != nil {
			t.Fatal("old canonical bytes reinterpreted")
		}
		state, e = applyV2Record(state, r, v2TestBinding())
		if e != nil || state.retirement != nil {
			t.Fatal("old parent metadata acquired native proof", e)
		}
		previousFile, previousSHA = file, serviceDigest(line)
	}
	if !state.done || state.parent == nil {
		t.Fatal("old metadata history lost")
	}
}

func TestV2NativeStartBoundsAndReservedCleanup(t *testing.T) {
	l := retirementTestLocator()
	parts := make([]string, retirementDepth)
	for n := range parts[:retirementDepth-1] {
		parts[n] = "p" + strings.Repeat("x", 26)
	}
	parts[len(parts)-1] = "libpod-" + l.CID
	l.Init.Cgroup = "/" + strings.Join(parts, "/")
	l.Root.Device, l.Root.Inode, l.Root.GID = ^uint64(0), ^uint64(0), ^uint32(0)
	l.MountID = ^uint64(0)
	l.Nodes = make([]retirementNode, len(parts))
	for n := range parts {
		i := l.Root
		i.Inode -= uint64(n + 1)
		l.Nodes[n] = retirementNode{Relative: strings.Join(parts[:n+1], "/"), Identity: i}
	}
	locatorBytes, _ := json.Marshal(l)
	if !l.valid() || len(locatorBytes) > retirementLimit {
		t.Fatal("maximum-shaped supported locator does not fit")
	}
	r := v2Record{Domain: v2JournalDomain, Sequence: 6, File: "unix:77:106", PreviousFile: "unix:77:105", PreviousSHA: strings.Repeat("d", 64), Kind: "start-ack-native", Parent: v2TestParent(), Retirement: &l}
	raw, _ := json.Marshal(r)
	if len(raw) <= v2RecordLimit || len(raw) > v2NativeRecordLimit {
		t.Fatal("large native envelope does not exercise distinct bound", len(raw))
	}
	if _, e := parseV2Record(raw, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e != nil {
		t.Fatal("large canonical native record", e)
	}
	state := v2JournalState{phase: "starting", pending: "start", cid: l.CID}
	if _, e := applyV2Record(state, r, l.Binding); e != nil {
		t.Fatal("large native record state", e)
	}
	// Parser-only size boundaries. Artificial CID padding is never a semantic
	// ACK: model validation must independently reject it at either exact limit.
	for _, kind := range []string{"start-ack", "start-ack-native"} {
		copy := r
		copy.Kind = kind
		if kind == "start-ack" {
			copy.Retirement = nil
		}
		base, _ := json.Marshal(copy)
		copy.CID = strings.Repeat("x", v2RecordBound(kind)-len(base))
		exact, _ := json.Marshal(copy)
		if len(exact) != v2RecordBound(kind) {
			t.Fatal("size fixture")
		}
		parsed, e := parseV2Record(exact, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA)
		if e != nil {
			t.Fatal("parser exact limit", kind, e)
		}
		if _, e := applyV2Record(state, parsed, l.Binding); e == nil {
			t.Fatal("padding became semantic native ACK")
		}
		copy.CID += "x"
		over, _ := json.Marshal(copy)
		if _, e := parseV2Record(over, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e == nil {
			t.Fatal("event limit widened", kind)
		}
	}
	if !v2BudgetAllows(121, "start-begin") || !v2BudgetAllows(122, "start-ack-native") || v2BudgetAllows(123, "start-ack-native") {
		t.Fatal("native ACK spent reserved teardown slot")
	}
	_, j := newV2Fixture(t)
	v2Starting(t, j)
	if j.appendNativeStart(v2TestParent(), &l) != nil {
		t.Fatal("large native storage")
	}
	for len(j.records) < 123 {
		v2Emit(t, j, "exec-begin", "exec-ack")
	}
	if j.append("exec-begin", "", nil) == nil || !j.blocked || j.poisoned {
		t.Fatal("native history exhausted reserved cleanup")
	}
	v2Emit(t, j, "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done")
	if !j.state.done || len(j.records) != v2RecordCount {
		t.Fatal("native history could not use exact reserved cleanup")
	}
}

func v2Starting(t *testing.T, j *v2Journal) {
	t.Helper()
	v2Emit(t, j, "volume-start", "volume-ack", "container-start", "container-ack", "start-begin")
}

func TestV2NativeStartStorageCopiesAndLegacyExclusion(t *testing.T) {
	dir, j := newV2Fixture(t)
	v2Starting(t, j)
	l := retirementTestLocator()
	p := v2TestParent()
	want, _ := json.Marshal(l)
	if e := j.appendNativeStart(p, &l); e != nil {
		t.Fatal("native-shaped synthetic metadata ACK", e)
	}
	raw := append([]byte(nil), j.records[6]...)
	l.Nodes[0].Identity.Inode += 100
	p.Parent.Mode = 0040777
	got, e := j.recordedRetirement()
	encoded, _ := json.Marshal(got)
	if e != nil || !bytes.Equal(encoded, want) || !bytes.Equal(j.records[6], raw) || j.state.parent.Parent.Mode != 0040700 {
		t.Fatal("caller mutation reached held native metadata")
	}
	got.Nodes[0].Identity.Inode += 100
	again, e := j.recordedRetirement()
	encoded, _ = json.Marshal(again)
	if e != nil || !bytes.Equal(encoded, want) {
		t.Fatal("returned snapshot shares Nodes")
	}
	if loaded, e := loadV2Journal(dir, v2TestBinding()); e == nil {
		loaded.close()
		t.Fatal("active native ACK lease admitted")
	}
	j.close()
	loaded, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal(e)
	}
	defer loaded.close()
	got, e = loaded.recordedRetirement()
	encoded, _ = json.Marshal(got)
	if e != nil || !bytes.Equal(encoded, want) || !loaded.recovered {
		t.Fatal("native metadata did not survive exact reopen")
	}
	if loaded.appendNativeStart(v2TestParent(), &got) == nil || loaded.append("exec-begin", "", nil) == nil || loaded.poisoned || len(loaded.records) != 7 {
		t.Fatal("recovered native history resumed Work or republished ACK")
	}
	// These remain synthetic ordering claims, not actual provider absence.
	v2Emit(t, loaded, "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done")
	if !loaded.state.done {
		t.Fatal("native metadata broke cleanup-only model")
	}

	legacyDir, legacy := newV2Fixture(t)
	v2Live(t, legacy)
	if _, e := legacy.recordedRetirement(); e == nil || bytes.Contains(legacy.records[6], []byte(`"retirement"`)) {
		t.Fatal("legacy bytes gained native proof")
	}
	legacy.close()
	old, e := loadV2Journal(legacyDir, v2TestBinding())
	if e != nil {
		t.Fatal(e)
	}
	defer old.close()
	if _, e := old.recordedRetirement(); e == nil || old.appendNativeStart(v2TestParent(), &got) == nil {
		t.Fatal("parent-only history upgraded")
	}
}

func TestV2NativeStartCanonicalTransitionRefusals(t *testing.T) {
	b := v2TestBinding()
	l := retirementTestLocator()
	starting := v2JournalState{phase: "starting", pending: "start", cid: l.CID}
	r := v2Record{Domain: v2JournalDomain, Sequence: 6, File: "unix:77:106", PreviousFile: "unix:77:105", PreviousSHA: strings.Repeat("d", 64), Kind: "start-ack-native", Parent: v2TestParent(), Retirement: &l}
	valid, _ := json.Marshal(r)
	if _, e := parseV2Record(valid, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e != nil {
		t.Fatal("canonical native record", e)
	}
	for _, raw := range [][]byte{append(valid, '\n'), append(valid, []byte("{}")...), bytes.Replace(valid, []byte(`"retirement":{`), []byte(`"retirement":null,"retirement":{`), 1), bytes.Replace(valid, []byte(`"retirement":{`), []byte(`"Retirement":{`), 1), bytes.Replace(valid, []byte(`"retirement":{`), []byte(`"unknown":null,"retirement":{`), 1)} {
		if _, e := parseV2Record(raw, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e == nil {
			t.Fatal("noncanonical native record admitted")
		}
	}
	legacy := r
	legacy.Kind, legacy.Retirement = "start-ack", nil
	legacyRaw, _ := json.Marshal(legacy)
	explicitNull := append(append([]byte(nil), legacyRaw[:len(legacyRaw)-1]...), []byte(`,"retirement":null}`)...)
	if _, e := parseV2Record(explicitNull, r.File, r.Sequence, r.PreviousFile, r.PreviousSHA); e == nil {
		t.Fatal("explicit null became omitted legacy field")
	}
	for _, kind := range []string{"intent", "volume-start", "volume-ack", "container-start", "container-ack", "container-candidate", "start-begin", "start-ack", "exec-begin", "exec-ack", "pause-begin", "pause-ack", "unpause-begin", "unpause-ack", "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done"} {
		wrong := r
		wrong.Kind = kind
		if _, e := applyV2Record(starting, wrong, b); e == nil {
			t.Fatal("locator attached to another kind", kind)
		}
	}
	for _, fault := range []string{"missing", "empty", "CID", "binding", "parent", "running", "candidate", "closing", "done"} {
		t.Run(fault, func(t *testing.T) {
			state, record := starting, r
			copy := retirementTestLocator()
			record.Retirement = &copy
			switch fault {
			case "missing":
				record.Retirement = nil
			case "empty":
				record.Retirement = &retirementLocator{}
			case "CID":
				state.cid = strings.Repeat("e", 64)
			case "binding":
				copy.Binding.Boot = strings.Repeat("e", 64)
			case "parent":
				record.Parent = nil
			case "running":
				state.phase, state.pending = "running", ""
			case "candidate":
				state.candidate = state.cid
			case "closing":
				state.closing = true
			case "done":
				state.done = true
			}
			if _, e := applyV2Record(state, record, b); e == nil || state.retirement != nil {
				t.Fatal("invalid native ACK promoted state")
			}
		})
	}
	_, generic := newV2Fixture(t)
	v2Starting(t, generic)
	if generic.append("start-ack-native", "", v2TestParent()) == nil || !generic.poisoned || generic.state.retirement != nil || len(generic.records) != 6 {
		t.Fatal("generic append synthesized native ACK")
	}
}

func TestV2NativeStartPublicationFailures(t *testing.T) {
	for _, fault := range []string{"open", "write", "short", "sync", "close", "directory", "revalidation"} {
		t.Run(fault, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Starting(t, j)
			fail := errors.New("synthetic native ACK publication failure")
			switch fault {
			case "open":
				j.ops.open = func(*os.Root, string, int, os.FileMode) (*os.File, error) { return nil, fail }
			case "write":
				j.ops.write = func(*os.File, []byte) (int, error) { return 0, fail }
			case "short":
				j.ops.write = func(f *os.File, b []byte) (int, error) { return f.Write(b[:len(b)/2]) }
			case "sync":
				j.ops.sync = func(*os.File) error { return fail }
			case "close":
				j.ops.close = func(f *os.File) error { f.Close(); return fail }
			case "directory":
				j.ops.directory = func(*os.Root) error { return fail }
			case "revalidation":
				j.ops.directory = func(root *os.Root) error {
					return root.WriteFile(j.recordName(0), []byte("synthetic corrupt prior prefix"), 0600)
				}
			}
			l := retirementTestLocator()
			if j.appendNativeStart(v2TestParent(), &l) == nil || !j.poisoned || j.state.retirement != nil || j.state.phase != "starting" || len(j.records) != 6 {
				t.Fatal("failed native publication promoted state")
			}
			if _, e := j.recordedRetirement(); e == nil || j.append("done", "", nil) == nil {
				t.Fatal("poisoned native writer gained authority")
			}
			if _, e := os.Stat(filepath.Join(dir, j.prefix()+"poison")); e != nil {
				t.Fatal("expected best-effort poison marker", e)
			}
			j.close()
			if loaded, e := loadV2Journal(dir, v2TestBinding()); e == nil {
				loaded.close()
				t.Fatal("poisoned/partial native journal reopened")
			}
		})
	}
}

func TestV2NativeStartFailedReturnAndRecordIdentity(t *testing.T) {
	t.Run("failed-sync-no-durable-poison", func(t *testing.T) {
		dir, j := newV2Fixture(t)
		v2Starting(t, j)
		// Lose the held root while reporting a synthetic sync error. Poison can
		// no longer be published, although the complete write remains visible.
		j.ops.sync = func(*os.File) error { j.base.close(); return errors.New("synthetic sync/root loss") }
		l := retirementTestLocator()
		if j.appendNativeStart(v2TestParent(), &l) == nil || !j.poisoned || j.state.retirement != nil || len(j.records) != 6 {
			t.Fatal("failed return promoted native metadata")
		}
		j.close()
		if _, e := os.Lstat(filepath.Join(dir, j.prefix()+"poison")); !os.IsNotExist(e) {
			t.Fatal("poison-unavailable control did not execute", e)
		}
		loaded, e := loadV2Journal(dir, v2TestBinding())
		if e != nil {
			t.Fatal("complete visible bytes", e)
		}
		defer loaded.close()
		got, e := loaded.recordedRetirement()
		if e != nil || got.CID != l.CID || !loaded.recovered {
			t.Fatal("complete claim lost", e)
		}
		if loaded.append("exec-begin", "", nil) == nil || loaded.appendNativeStart(v2TestParent(), &got) == nil {
			t.Fatal("failed-return claim resumed Work")
		}
	})
	for _, kind := range []string{"native-record", "previous-record", "hardlink", "lost-native-tail", "unobserved-native-record", "unobserved-native-tail"} {
		t.Run(kind, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Starting(t, j)
			l := retirementTestLocator()
			if j.appendNativeStart(v2TestParent(), &l) != nil {
				t.Fatal("fixture")
			}
			n := 6
			if kind == "previous-record" {
				n = 5
			}
			name := j.recordName(n)
			if kind == "hardlink" {
				if os.Link(filepath.Join(dir, name), filepath.Join(dir, "held-native-link")) != nil {
					t.Fatal("hardlink fixture")
				}
			} else if strings.HasSuffix(kind, "native-tail") {
				if os.Remove(filepath.Join(dir, name)) != nil {
					t.Fatal("tail loss fixture")
				}
			} else {
				if os.Rename(filepath.Join(dir, name), filepath.Join(dir, "held-native-original")) != nil {
					t.Fatal("replacement fixture")
				}
				f, e := securefs.OpenRootFile(j.base.root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if e != nil {
					t.Fatal(e)
				}
				_, we := f.Write(j.records[n])
				id, ie := securefs.Identity(f)
				ce := f.Close()
				var original v2Record
				json.Unmarshal(j.records[n], &original)
				if we != nil || ie != nil || ce != nil || id == original.File {
					t.Fatal("replacement native identity not observed")
				}
			}
			if !strings.HasPrefix(kind, "unobserved-") {
				if _, e := j.recordedRetirement(); e == nil || !j.poisoned {
					t.Fatal("live writer accepted/restorable changed prefix")
				}
			}
			j.close()
			loaded, e := loadV2Journal(dir, v2TestBinding())
			if kind != "unobserved-native-tail" {
				if e == nil {
					loaded.close()
					t.Fatal("changed native record identity admitted")
				}
				return
			}
			if e != nil {
				t.Fatal("valid shorter prefix", e)
			}
			defer loaded.close()
			if _, e := loaded.recordedRetirement(); e == nil || loaded.state.parent != nil || loaded.appendNativeStart(v2TestParent(), &l) == nil {
				t.Fatal("lost native ACK recaptured/upgraded")
			}
		})
	}
}
