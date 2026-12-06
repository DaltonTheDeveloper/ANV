package guard

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestPodmanWorkSeedActualArchiveAndCapacity(t *testing.T) {
	files := map[string][]byte{"empty.txt": {}, "nested/file.txt": []byte("public synthetic source\x10\x11\n")}
	paths := []string{"empty.txt", "nested/file.txt", "new.txt"}
	for _, pty := range []bool{false, true} {
		plan, e := planPodmanWork(files, paths, []string{"/probe", "reviewed-change"}, pty)
		if e != nil || len(plan.seeds) != 1 || plan.records > v2RecordCount || plan.resizeMax != map[bool]int{false: 0, true: 16}[pty] || bytes.ContainsAny(plan.seeds[0], "\x10\x11") {
			t.Fatal("preflight/capacity or detach-safe encoding", e)
		}
		data, e := base64.StdEncoding.DecodeString(string(plan.seeds[0]))
		if e != nil {
			t.Fatal(e)
		}
		reader := tar.NewReader(bytes.NewReader(data))
		seen := map[string][]byte{}
		for {
			h, e := reader.Next()
			if e == io.EOF {
				break
			}
			if e != nil || h.Uid != 65534 || h.Gid != 65534 {
				t.Fatal("native seed archive metadata", e)
			}
			if h.Typeflag == tar.TypeReg {
				seen[h.Name], e = io.ReadAll(reader)
				if e != nil {
					t.Fatal(e)
				}
			} else if h.Typeflag != tar.TypeDir {
				t.Fatal("non-file seed entry")
			}
		}
		if len(seen) != len(files) || !bytes.Equal(seen["nested/file.txt"], files["nested/file.txt"]) {
			t.Fatal("seed changed public data")
		}
		if empty, ok := seen["empty.txt"]; !ok || len(empty) != 0 {
			t.Fatal("empty presence lost")
		}
	}
	// The admitted16MiB source exceeds finite-exec's16MiB input after TAR/base64
	// framing. The integrated seed transport must plan the real encoding.
	large := map[string][]byte{}
	var selected []string
	for i := 0; i < 16; i++ {
		name := fmt.Sprintf("file-%02d.txt", i)
		large[name] = bytes.Repeat([]byte{'x'}, workFileLimit)
		selected = append(selected, name)
	}
	plan, e := planPodmanWork(large, selected, []string{"/probe"}, false)
	if e != nil || len(plan.seeds) < 2 {
		t.Fatal("actual full payload framing must be chunked", e)
	}
	total := 0
	for _, seed := range plan.seeds {
		if len(seed) > execCaptureLimit {
			t.Fatal("seed exceeds finite transport bound")
		}
		total += len(seed)
	}
	if total <= execCaptureLimit || total > podmanWorkSeedLimit || plan.records != 31+len(plan.seeds)*4 {
		t.Fatal("encoded total/capacity framing", total, plan.records)
	}
}

// Ordering/storage controls only. No record or this fixture is a native
// barrier, provider ACK, recovered Work capability or public admission.
func podmanWorkMetadata(t *testing.T) (string, *v2Journal) {
	t.Helper()
	directory, j := newV2Fixture(t)
	v2Emit(t, j, "provider-gates-begin", "provider-work-begin", "volume-start", "volume-ack", "container-start", "container-ack", "start-begin")
	locator := retirementTestLocator()
	if j.appendNativeStart(v2TestParent(), &locator) != nil {
		t.Fatal("synthetic native-start metadata")
	}
	return directory, j
}

func TestPodmanWorkMetadataSealAndExactAckOrder(t *testing.T) {
	_, j := podmanWorkMetadata(t)
	v2ProviderExecMetadata(t, j, strings.Repeat("d", 64))
	v2Emit(t, j, "pause-begin", "pause-ack", "work-seal")
	for _, kind := range []string{"work-seal", "exec-create-begin", "unpause-begin", "pause-begin", "provider-work-begin"} {
		if _, e := applyV2Record(j.state, v2Record{Kind: kind, Sequence: len(j.records)}, j.intent.Binding); e == nil {
			t.Fatal("sealed metadata admitted further work", kind)
		}
	}
	v2Emit(t, j, "container-remove-begin")
	if _, e := applyV2Record(j.state, v2Record{Kind: "container-absent", Sequence: len(j.records)}, j.intent.Binding); e == nil {
		t.Fatal("API absence substituted for actual delete ACK")
	}
	v2Emit(t, j, "container-remove-ack", "container-absent", "volume-remove-begin")
	if _, e := applyV2Record(j.state, v2Record{Kind: "volume-absent", Sequence: len(j.records)}, j.intent.Binding); e == nil {
		t.Fatal("volume absence substituted for actual removal ACK")
	}
	v2Emit(t, j, "volume-remove-ack", "volume-absent", "done")
	if !j.state.done || !j.state.sealed || !j.state.work {
		t.Fatal("complete metadata order")
	}
	// Historical forward provider prefixes never acquire the new purpose/seal.
	_, old := v2ProviderMetadata(t)
	for _, kind := range []string{"work-seal", "provider-work-begin", "container-remove-begin", "container-remove-ack"} {
		if _, e := applyV2Record(old.state, v2Record{Kind: kind, Sequence: len(old.records)}, old.intent.Binding); e == nil {
			t.Fatal("historical provider metadata gained new authority", kind)
		}
	}
}

func TestPodmanWorkMetadataNestedResizeAndClosingBudget(t *testing.T) {
	_, j := podmanWorkMetadata(t)
	v2Emit(t, j, "exec-create-begin")
	id := strings.Repeat("d", 64)
	if j.appendExecCreated(id) != nil {
		t.Fatal("known execution metadata")
	}
	v2Emit(t, j, "exec-start-begin")
	probe := func(kind, execution string) error {
		_, e := applyV2Record(j.state, v2Record{Kind: kind, Execution: execution, Sequence: len(j.records)}, j.intent.Binding)
		return e
	}
	if probe("exec-resize-begin", strings.Repeat("e", 64)) == nil || j.appendRecord("exec-resize-begin", "", nil, nil, id) != nil {
		t.Fatal("resize did not bind the active original exec")
	}
	for _, kind := range []string{"exec-resize-begin", "exec-terminal-ack", "work-seal", "pause-begin"} {
		execution := ""
		if kind == "exec-resize-begin" {
			execution = id
		}
		if probe(kind, execution) == nil {
			t.Fatal("pending resize became a joined control", kind)
		}
	}
	if probe("exec-resize-ack", strings.Repeat("e", 64)) == nil || j.appendRecord("exec-resize-ack", "", nil, nil, id) != nil {
		t.Fatal("resize ACK selected another exec")
	}
	for i := 1; i < podmanWorkResizeLimit; i++ {
		if j.appendRecord("exec-resize-begin", "", nil, nil, id) != nil || j.appendRecord("exec-resize-ack", "", nil, nil, id) != nil {
			t.Fatal("bounded resize pair", i)
		}
	}
	if probe("exec-resize-begin", id) == nil {
		t.Fatal("unbounded resize dispatch")
	}
	// Exact remaining pause+closing records fit; one fewer slot refuses before
	// a new dispatch. A pending terminal ACK is reserved with resize begin.
	if !v2WorkBudgetAllows(118, "pause-begin") || !v2WorkBudgetAllows(119, "pause-ack") || !v2WorkBudgetAllows(120, "work-seal") || v2WorkBudgetAllows(121, "work-seal") || v2WorkBudgetAllows(116, "exec-resize-begin") {
		t.Fatal("closing reserve can be consumed by forward work")
	}
}

func TestPodmanWorkPreflightRejectsUnsafeAuthorityBeforeResources(t *testing.T) {
	for _, row := range []struct {
		files map[string][]byte
		paths []string
		argv  []string
	}{
		{map[string][]byte{"../escape": {}}, []string{"../escape"}, []string{"/probe"}},
		{map[string][]byte{"file.txt": {}}, []string{"other.txt"}, []string{"/probe"}},
		{map[string][]byte{"file.txt": {}}, []string{"file.txt", "file.txt"}, []string{"/probe"}},
		{map[string][]byte{"file.txt": {}}, []string{"file.txt"}, []string{"relative"}},
		{map[string][]byte{"file.txt": {}}, []string{"file.txt"}, []string{"/probe", "bad\x00arg"}},
		{map[string][]byte{"file.txt": make([]byte, workFileLimit+1)}, []string{"file.txt"}, []string{"/probe"}},
	} {
		if plan, e := planPodmanWork(row.files, row.paths, row.argv, true); e == nil || plan.seeds != nil {
			t.Fatal("unsafe input produced a plan")
		}
	}
}
