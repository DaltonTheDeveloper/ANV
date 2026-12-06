package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func applicationFixture(t *testing.T) (*os.Root, []byte, []byte, string) {
	t.Helper()
	r := root(t)
	p := r.Name()
	var e error
	if InitOwner(r) != nil {
		t.Fatal("owner")
	}
	key := make([]byte, 32)
	rand.Read(key)
	if _, e := Import(r, key, []byte("APP_A=synthetic-a\nAPP_B=synthetic-b\n")); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(p, "unlock.key")
	if privateWrite(r, "unlock.key", key) != nil {
		t.Fatal("key")
	}
	clear(key)
	b, e := ApplicationBinding(r)
	if e != nil {
		t.Fatal(e)
	}
	pplan := aa.Plan{Kind: aa.PlanKind, Version: 1, Root: b, WorkerProfileSHA256: strings.Repeat("b", 64), Worker: aa.WorkerBinding{Machine: strings.Repeat("1", 32), Boot: "12345678-1234-1234-1234-123456789abc", Architecture: "amd64", WorkerSHA256: strings.Repeat("c", 64), ConfigSHA256: strings.Repeat("d", 64)}, Backend: "docker", Image: "sha256:" + strings.Repeat("e", 64), ManifestSHA256: strings.Repeat("f", 64), Profile: aa.Profile, Argv: []string{aa.ApplicationPath}, Keys: []string{"APP_A"}, Network: "none", Input: "none", Output: "discard", Artifacts: "none", ExpiresUnix: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("2", 64)}
	raw, _ := json.Marshal(pplan)
	sig, e := SignApplication(r, raw, aa.Hash(raw))
	if e != nil {
		t.Fatal(e)
	}
	return r, raw, sig, keyPath
}
func TestApplicationReservationSixteenWay(t *testing.T) {
	r, raw, sig, _ := applicationFixture(t)
	var wg sync.WaitGroup
	var success atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if a, e := ReserveApplication(r, raw, sig); e == nil {
				if !a.Current() {
					t.Error("not current")
				}
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("one-use", success.Load())
	}
}
func TestApplicationLazySelectionAndGeneration(t *testing.T) {
	r, raw, sig, keyPath := applicationFixture(t)
	a, e := ReserveApplication(r, raw, sig)
	if e != nil || a.Begin() != nil || a.Begin() == nil {
		t.Fatal("begin")
	}
	v, e := aa.Verify(a.Proof(), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	request, _ := aa.Bootstrap(v, strings.Repeat("3", 32))
	selected, e := a.ResolveKeyFile(keyPath, request)
	if e != nil || len(selected.Entries) != 1 || selected.Entries[0].Name != "APP_A" || !bytes.Equal(selected.Entries[0].Value, []byte("synthetic-a")) {
		t.Fatal("selection")
	}
	selected.Clear()
	if _, e := a.ResolveKeyFile(keyPath, request); e == nil {
		t.Fatal("double unlock")
	}
	data, e := os.ReadFile(filepath.Join(r.Name(), "vault.bin"))
	if e != nil {
		t.Fatal(e)
	}
	if os.Rename(filepath.Join(r.Name(), "vault.bin"), filepath.Join(r.Name(), "retained-vault.bin")) != nil || privateWrite(r, "vault.bin", data) != nil {
		t.Fatal("replacement")
	}
	if a.Current() {
		t.Fatal("equal-byte replacement accepted")
	}
}
func TestApplicationFailedUnlockStaysSpent(t *testing.T) {
	r, raw, sig, _ := applicationFixture(t)
	a, e := ReserveApplication(r, raw, sig)
	if e != nil || a.Begin() != nil {
		t.Fatal("reserve")
	}
	v, _ := aa.Verify(a.Proof(), time.Now())
	request, _ := aa.Bootstrap(v, strings.Repeat("3", 32))
	if _, e := a.ResolveKeyFile(filepath.Join(r.Name(), "absent-key"), request); e == nil {
		t.Fatal("missing key")
	}
	if _, e := ReserveApplication(r, raw, sig); e == nil {
		t.Fatal("refund")
	}
}
