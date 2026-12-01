package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"strings"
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
