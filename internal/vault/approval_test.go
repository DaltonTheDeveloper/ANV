package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestOwnerSelectedUse(t *testing.T) {
	r := root(t)
	if e := InitOwner(r); e != nil {
		t.Fatal(e)
	}
	k := bytes.Repeat([]byte{9}, 32)
	if _, e := Import(r, k, []byte("API_KEY=synthetic-selected\nOTHER=synthetic-unselected\n")); e != nil {
		t.Fatal(e)
	}
	p := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"API_KEY"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("c", 64)}
	data, _ := json.Marshal(p)
	h := sha256.Sum256(data)
	sig, e := SignPlan(r, data, hex.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = SignPlan(r, data, strings.Repeat("0", 64)); e == nil {
		t.Fatal("review hash ignored")
	}
	v, e := Authorize(r, data, sig)
	if e != nil {
		t.Fatal(e)
	}
	called := false
	if e = Use(r, k, v, func(m map[string]string) error {
		called = true
		if len(m) != 1 || m["API_KEY"] != "synthetic-selected" {
			t.Fatal("wrong selected values")
		}
		return nil
	}); e != nil || !called {
		t.Fatal("authorized use failed")
	}
	if e = Use(r, k, v, func(map[string]string) error { t.Fatal("replay executed"); return nil }); e == nil {
		t.Fatal("replay accepted")
	}
	if e = Use(r, k, approval.Verified{}, func(map[string]string) error { t.Fatal("zero proof executed"); return nil }); e == nil {
		t.Fatal("zero proof accepted")
	}
}

func TestConcurrentApprovalAndFailedRunConsumption(t *testing.T) {
	r := root(t)
	if e := InitOwner(r); e != nil {
		t.Fatal(e)
	}
	k := bytes.Repeat([]byte{11}, 32)
	if _, e := Import(r, k, []byte("API_KEY=synthetic-selected\nOTHER=synthetic-unselected\n")); e != nil {
		t.Fatal(e)
	}
	p := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"API_KEY"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("d", 64)}
	data, _ := json.Marshal(p)
	h := sha256.Sum256(data)
	sig, e := SignPlan(r, data, hex.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	v, e := Authorize(r, data, sig)
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if e := Use(r, k, v, func(selected map[string]string) error {
				calls.Add(1)
				if len(selected) != 1 || selected["API_KEY"] != "synthetic-selected" {
					t.Error("wrong selected values")
				}
				return Err // A failed runtime must still consume the approval.
			}); e == nil {
				t.Error("failed or replayed run succeeded")
			}
		}()
	}
	close(start)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("approval did not authorize exactly one attempt")
	}
	if e := Use(r, k, v, func(map[string]string) error {
		t.Fatal("failed execution approval was reused")
		return nil
	}); e == nil {
		t.Fatal("failed run approval remained usable")
	}
}

func TestLegacyVaultNamesAndUsePreserveValue(t *testing.T) {
	r := root(t)
	key := bytes.Repeat([]byte{21}, 32)
	legacy, e := seal(key, []byte("API_KEY=synthetic  \n"))
	if e != nil {
		t.Fatal(e)
	}
	if e = privateWrite(r, "vault.bin", legacy); e != nil {
		t.Fatal(e)
	}
	if names, e := Names(r, key); e != nil || len(names) != 1 || names[0] != "API_KEY" {
		t.Fatal("legacy names failed")
	}
	if e = InitOwner(r); e != nil {
		t.Fatal(e)
	}
	p := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"API_KEY"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("e", 64)}
	data, _ := json.Marshal(p)
	h := sha256.Sum256(data)
	sig, e := SignPlan(r, data, hex.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	v, e := Authorize(r, data, sig)
	if e != nil {
		t.Fatal(e)
	}
	if e = Use(r, key, v, func(selected map[string]string) error {
		if selected["API_KEY"] != "synthetic  " {
			t.Fatal("legacy value silently changed")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
