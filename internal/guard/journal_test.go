package guard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const journalTestTX = "aabbccddaabbccddaabbccddaabbccdd"

func newJournalFixture(t *testing.T) (string, *workJournal) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "runtime")
	if InitRuntimeState(dir) != nil {
		t.Fatal("state init")
	}
	j, e := createWorkJournal(dir, strings.Repeat("d", 64), "sha256:"+strings.Repeat("e", 64), journalTestTX)
	if e != nil {
		t.Fatal("journal create")
	}
	return dir, j
}

func TestJournalPrivateCanonicalLifecycle(t *testing.T) {
	dir, j := newJournalFixture(t)
	if _, e := loadWorkJournal(dir, journalTestTX); e == nil {
		t.Fatal("active lease accepted")
	}
	if _, e := createWorkJournal(dir, j.intent.Engine, j.intent.Image, journalTestTX); e == nil {
		t.Fatal("existing transaction overwritten")
	}
	volumePath := filepath.Join(dir, "synthetic-engine", "_data")
	if j.volume(volumePath) != nil || j.container(strings.Repeat("f", 64)) != nil {
		t.Fatal("identity publication")
	}
	intent, e := j.read(".intent.json")
	if e != nil || bytes.Contains(intent, []byte("source")) || bytes.Contains(intent, []byte("argv")) {
		t.Fatal("unexpected journal data")
	}
	j.close()
	loaded, e := loadWorkJournal(dir, journalTestTX)
	if e != nil {
		t.Fatal("retained journal could not load")
	}
	defer loaded.close()
	if loaded.cid != strings.Repeat("f", 64) || loaded.volumePath != volumePath || loaded.done() != nil || loaded.done() != nil {
		t.Fatal("identity or idempotent completion")
	}
}

func TestJournalRequiresDistinctExplicitInitialization(t *testing.T) {
	if InitRuntimeState("") == nil {
		t.Fatal("empty path accepted")
	}
	dir := t.TempDir()
	if InitRuntimeState(dir) == nil {
		t.Fatal("existing directory adopted")
	}
	if _, e := journalRoot(dir); e == nil {
		t.Fatal("uninitialized root accepted")
	}
	for _, tx := range []string{"", "../escape", strings.Repeat("A", 32), strings.Repeat("a", 31)} {
		if _, e := loadWorkJournal(dir, tx); e == nil {
			t.Fatal("invalid transaction accepted")
		}
	}
}

func TestJournalRefusesCorruptOrNoncanonicalRecords(t *testing.T) {
	for _, fault := range []string{"duplicate", "unknown", "trailing", "whitespace", "oversize", "backend", "endpoint", "root", "lease", "container", "volume", "done"} {
		t.Run(fault, func(t *testing.T) {
			dir, j := newJournalFixture(t)
			intent, _ := j.read(".intent.json")
			j.close()
			name := journalTestTX + ".intent.json"
			b := intent
			var v map[string]any
			json.Unmarshal(intent, &v)
			switch fault {
			case "duplicate":
				b = append([]byte(`{"version":1,`), intent[1:]...)
			case "unknown":
				v["secret"] = "synthetic-only"
				b, _ = json.Marshal(v)
			case "trailing":
				b = append(b, []byte("{}")...)
			case "whitespace":
				b = append(b, '\n')
			case "oversize":
				b = bytes.Repeat([]byte("x"), 2049)
			case "backend":
				v["backend"] = "podman"
				b, _ = json.Marshal(v)
			case "endpoint":
				v["endpoint"] = "tcp://unrelated"
				b, _ = json.Marshal(v)
			case "root":
				v["root_identity"] = "foreign"
				b, _ = json.Marshal(v)
			case "lease":
				v["lease_identity"] = "foreign"
				b, _ = json.Marshal(v)
			default:
				name = journalTestTX + "." + fault
				b = []byte("invalid")
			}
			// Owner-side fault injection into this synthetic private fixture.
			r, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			if fault == "container" || fault == "volume" || fault == "done" {
				f, e := securefs.OpenRootFile(r, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
				if e != nil {
					t.Fatal(e)
				}
				f.Write(b)
				f.Close()
			} else if os.WriteFile(filepath.Join(dir, name), b, 0600) != nil {
				t.Fatal("fault write")
			}
			r.Close()
			if got, e := loadWorkJournal(dir, journalTestTX); e == nil {
				got.close()
				t.Fatal("invalid journal accepted")
			}
		})
	}
}

func TestJournalLeaseChild(t *testing.T) {
	dir := os.Getenv("ANV_JOURNAL_LEASE_CHILD")
	if dir == "" {
		t.Skip("native subprocess helper")
	}
	j, e := loadWorkJournal(dir, journalTestTX)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	fmt.Println("journal-lease-held")
	time.Sleep(time.Hour)
}

// Actual native OS process death must release the lease, including Windows
// LockFileEx and Darwin flock. This is storage/lease proof, not daemon proof.
func TestJournalNativeProcessDeathReleasesLease(t *testing.T) {
	dir, j := newJournalFixture(t)
	j.close()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(exe, "-test.run=^TestJournalLeaseChild$", "-test.count=1")
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "ANV_JOURNAL_LEASE_CHILD=") {
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(c.Env, "ANV_JOURNAL_LEASE_CHILD="+dir)
	p, e := c.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if c.Start() != nil {
		t.Fatal("lease child start")
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(p).ReadString('\n'); ready <- strings.TrimSpace(line) }()
	select {
	case s := <-ready:
		if s != "journal-lease-held" {
			t.Fatal("child failed to acquire lease")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("child startup deadline")
	}
	if other, e := loadWorkJournal(dir, journalTestTX); e == nil {
		other.close()
		t.Fatal("active child lease accepted")
	}
	if c.Process.Kill() != nil {
		t.Fatal("actual child kill")
	}
	c.Wait()
	loaded, e := loadWorkJournal(dir, journalTestTX)
	if e != nil {
		t.Fatal("dead process retained native lease")
	}
	loaded.close()
}
