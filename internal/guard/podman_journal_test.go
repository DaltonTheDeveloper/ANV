package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func v2TestBinding() v2Binding {
	return v2Binding{Domain: v2JournalDomain, Version: 2, Backend: "podman", Policy: v2JournalPolicy, Service: strings.Repeat("a", 64), Boot: strings.Repeat("b", 64), ProfileRoot: "unix:1:2", Graph: "unix:1:3", Image: "sha256:" + strings.Repeat("e", 64), Transaction: journalTestTX}
}
func v2TestParent() *volumeParentIdentity {
	return &volumeParentIdentity{Root: nativeDirIdentity{Device: 1, Inode: 2, Mode: 0040700}, Graph: nativeDirIdentity{Device: 1, Inode: 3, Mode: 0040700}, Volumes: nativeDirIdentity{Device: 1, Inode: 4, Mode: 0040700}, Parent: nativeDirIdentity{Device: 1, Inode: 5, Mode: 0040700, UID: 65534, GID: 65534}}
}
func newV2Fixture(t *testing.T) (string, *v2Journal) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "v2-state")
	if InitRuntimeState(dir) != nil {
		t.Fatal("private state init")
	}
	j, e := createV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal("V2 intent", e)
	}
	t.Cleanup(j.close)
	return dir, j
}
func v2Emit(t *testing.T, j *v2Journal, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		cid := ""
		var parent *volumeParentIdentity
		if kind == "container-ack" || kind == "container-candidate" {
			cid = strings.Repeat("c", 64)
		}
		if kind == "start-ack" {
			parent = v2TestParent()
		}
		if e := j.append(kind, cid, parent); e != nil {
			t.Fatal("V2 fixture transition", kind, e)
		}
	}
}
func v2Live(t *testing.T, j *v2Journal) {
	v2Emit(t, j, "volume-start", "volume-ack", "container-start", "container-ack", "start-begin", "start-ack")
}

func TestV2JournalCanonicalStorageLifecycle(t *testing.T) {
	dir, j := newV2Fixture(t)
	if _, e := loadV2Journal(dir, j.intent.Binding); e == nil {
		t.Fatal("active lease admitted")
	}
	if _, e := createV2Journal(dir, j.intent.Binding); e == nil {
		t.Fatal("reused transaction")
	}
	v2Live(t, j)
	v2Emit(t, j, "exec-begin", "exec-ack", "pause-begin", "pause-ack", "unpause-begin", "unpause-ack")
	j.close()
	loaded, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal(e)
	}
	defer loaded.close()
	if !loaded.recovered || loaded.state.phase != "running" || loaded.state.cid != strings.Repeat("c", 64) {
		t.Fatal("cleanup view mismatch")
	}
	// These are synthetic state facts; no provider or actual absence is attested.
	v2Emit(t, loaded, "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done")
	if !loaded.state.done {
		t.Fatal("modeled done missing")
	}
	loaded.close()
	again, e := loadV2Journal(dir, v2TestBinding())
	if e != nil {
		t.Fatal(e)
	}
	defer again.close()
	if !again.state.done {
		t.Fatal("retained modeled completion lost")
	}
	if _, e := loadWorkJournal(dir, journalTestTX); e == nil {
		t.Fatal("V2 interpreted as V1 Docker authority")
	}
	for _, raw := range again.records {
		if bytes.Contains(raw, []byte("argv")) || bytes.Contains(raw, []byte("password")) {
			t.Fatal("command/value journal data")
		}
	}
}

func TestV2JournalUnknownAllocationsAndCleanupOnlyLoading(t *testing.T) {
	for _, kinds := range [][]string{nil, {"volume-start"}, {"volume-start", "volume-ack"}, {"volume-start", "volume-ack", "container-start"}, {"volume-start", "volume-ack", "container-start", "container-candidate"}, {"volume-start", "volume-ack", "container-start", "container-ack", "start-begin"}} {
		t.Run(strings.Join(kinds, "/"), func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Emit(t, j, kinds...)
			j.close()
			loaded, e := loadV2Journal(dir, v2TestBinding())
			if e != nil {
				t.Fatal(e)
			}
			defer loaded.close()
			if loaded.append("container-remove-begin", "", nil) == nil || !loaded.poisoned {
				t.Fatal("unknown allocation/first-custody window promoted")
			}
		})
	}
	for _, kind := range []string{"volume-start", "container-start", "container-ack", "start-begin", "exec-begin", "pause-begin", "unpause-begin"} {
		t.Run("recovered/"+kind, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Live(t, j)
			j.close()
			loaded, e := loadV2Journal(dir, v2TestBinding())
			if e != nil {
				t.Fatal(e)
			}
			defer loaded.close()
			if loaded.append(kind, "", nil) == nil {
				t.Fatal("recovered Work/allocation permitted")
			}
		})
	}
	_, candidate := newV2Fixture(t)
	v2Emit(t, candidate, "volume-start", "volume-ack", "container-start", "container-candidate")
	if candidate.append("container-ack", strings.Repeat("c", 64), nil) == nil {
		t.Fatal("candidate promoted to ACK")
	}
}

func TestV2JournalPublicationFailuresPermanentlyPoison(t *testing.T) {
	for _, fault := range []string{"open", "write", "short", "sync", "close", "directory", "revalidation"} {
		t.Run(fault, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			fail := errors.New("synthetic publication fault")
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
					if securefs.SyncDirectory(root) != nil {
						return fail
					}
					// Owner-only fault after the new record closes: the complete
					// old prefix must be reread, not merely the new record.
					f, e := root.OpenFile(j.recordName(0), os.O_WRONLY|os.O_TRUNC, 0)
					if e != nil {
						return e
					}
					_, e = f.Write([]byte("synthetic-corrupt-prefix"))
					f.Close()
					return e
				}
			}
			if j.append("volume-start", "", nil) == nil || !j.poisoned || len(j.records) != 1 || j.state.phase != "intent" {
				t.Fatal("publication failure advanced state")
			}
			if j.append("done", "", nil) == nil {
				t.Fatal("poisoned writer produced completion")
			}
			if _, e := os.Stat(filepath.Join(dir, j.prefix()+"poison")); e != nil {
				t.Fatal("expected best-effort marker", e)
			}
			if fault != "open" {
				if _, e := os.Stat(filepath.Join(dir, j.recordName(1))); e != nil {
					t.Fatal("partial publication not retained")
				}
			}
			j.close()
			if _, e := loadV2Journal(dir, v2TestBinding()); e == nil {
				t.Fatal("poison marker ignored")
			}
		})
	}
}

func TestV2JournalCanonicalAndNativeCustodyRefusals(t *testing.T) {
	for _, fault := range []string{"duplicate", "unknown", "missing", "null", "trailing", "whitespace", "oversize", "kind", "domain", "sequence", "own-id", "service", "boot", "profile", "root", "marker", "lease", "lease-data", "previous", "replacement", "hardlink", "mixed-v1", "case-alias", "hole", "poison"} {
		t.Run(fault, func(t *testing.T) {
			dir, j := newV2Fixture(t)
			v2Emit(t, j, "volume-start")
			name := j.recordName(0)
			raw := append([]byte{}, j.records[0]...)
			j.close()
			var r v2Record
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("fixture")
			}
			modified := true
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"domain":"`+v2JournalDomain+`",`), raw[1:]...)
				modified = false
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"argv":"synthetic-forbidden"}`)...)
				modified = false
			case "missing":
				raw = bytes.Replace(raw, []byte(`"container_id":"",`), nil, 1)
				modified = false
			case "null":
				raw = bytes.Replace(raw, []byte(`"container_id":""`), []byte(`"container_id":null`), 1)
				modified = false
			case "trailing":
				raw = append(raw, []byte("{}")...)
				modified = false
			case "whitespace":
				raw = append(raw, '\n')
				modified = false
			case "oversize":
				raw = bytes.Repeat([]byte("x"), v2RecordLimit+1)
				modified = false
			case "kind":
				r.Kind = "done"
			case "domain":
				r.Domain = "ANV-WORK-1"
			case "sequence":
				r.Sequence = 1
			case "own-id":
				r.File = "unix:1:999"
			case "service":
				r.Intent.Binding.Service = strings.Repeat("f", 64)
			case "boot":
				r.Intent.Binding.Boot = strings.Repeat("f", 64)
			case "profile":
				r.Intent.Binding.ProfileRoot = "unix:1:999"
			case "root":
				r.Intent.Root = "unix:1:999"
			case "marker":
				r.Intent.Marker = "unix:1:999"
			case "lease":
				r.Intent.Lease = "unix:1:999"
			case "lease-data":
				name = j.leaseName()
				raw = []byte("x")
				modified = false
			case "previous":
				r.PreviousSHA = strings.Repeat("f", 64)
			case "replacement":
				if os.Rename(filepath.Join(dir, name), filepath.Join(dir, "retained-original")) != nil {
					t.Fatal("replacement fixture")
				}
				rt, e := os.OpenRoot(dir)
				if e != nil {
					t.Fatal(e)
				}
				f, e := securefs.OpenRootFile(rt, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if e != nil {
					t.Fatal(e)
				}
				f.Write(raw)
				id, e := securefs.Identity(f)
				f.Close()
				rt.Close()
				if e != nil || id == r.File {
					t.Fatal("actual identity replacement not observed")
				}
				modified = false
			case "hardlink":
				if os.Link(filepath.Join(dir, name), filepath.Join(dir, "retained-link")) != nil {
					t.Fatal("hardlink fixture")
				}
				modified = false
			case "mixed-v1":
				name = journalTestTX + ".intent.json"
				raw = []byte("{}")
				modified = false
			case "case-alias":
				name = strings.ToUpper(journalTestTX) + ".FOREIGN"
				raw = []byte("{}")
				modified = false
			case "hole":
				if os.Remove(filepath.Join(dir, name)) != nil {
					t.Fatal("hole fixture")
				}
				modified = false
			case "poison":
				name = j.prefix() + "poison"
				raw = []byte("incomplete")
				modified = false
			}
			if modified {
				raw, _ = json.Marshal(r)
			}
			if fault != "replacement" && fault != "hardlink" && fault != "hole" {
				if os.WriteFile(filepath.Join(dir, name), raw, 0600) != nil {
					t.Fatal("owner fault fixture")
				}
			}
			if _, e := loadV2Journal(dir, v2TestBinding()); e == nil {
				t.Fatal("corrupt/mixed/replaced record admitted", fault)
			}
		})
	}
}

func TestV2JournalV1V2ConcurrentReservation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared-state")
	if InitRuntimeState(dir) != nil {
		t.Fatal("fixture")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var v1 *workJournal
	var v2 *v2Journal
	var e1, e2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		v1, e1 = createWorkJournal(dir, strings.Repeat("d", 64), v2TestBinding().Image, journalTestTX)
	}()
	go func() { defer wg.Done(); <-start; v2, e2 = createV2Journal(dir, v2TestBinding()) }()
	close(start)
	wg.Wait()
	if (e1 == nil) == (e2 == nil) {
		t.Fatal("common exclusive reservation did not select exactly one version", e1, e2)
	}
	if v1 != nil {
		v1.close()
		a, e := loadWorkJournal(dir, journalTestTX)
		if e != nil {
			t.Fatal(e)
		}
		a.close()
		if b, e := loadV2Journal(dir, v2TestBinding()); e == nil {
			b.close()
			t.Fatal("V1 became V2 authority")
		}
	}
	if v2 != nil {
		v2.close()
		a, e := loadV2Journal(dir, v2TestBinding())
		if e != nil {
			t.Fatal(e)
		}
		a.close()
		if b, e := loadWorkJournal(dir, journalTestTX); e == nil {
			b.close()
			t.Fatal("V2 became V1 authority")
		}
	}
}
