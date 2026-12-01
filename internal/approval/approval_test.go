package approval

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBoundPlan(t *testing.T) {
	now := time.Unix(1800000000, 0)
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p := Plan{1, "sha256:" + strings.Repeat("a", 64), []string{"/app", "fixed"}, []string{"API_KEY"}, strings.Repeat("b", 64), "none", now.Add(time.Minute).Unix(), strings.Repeat("c", 64)}
	b, _ := json.Marshal(p)
	sig, e := Sign(b, priv, now)
	if e != nil {
		t.Fatal(e)
	}
	v, e := Verify(b, sig, pub, now)
	if e != nil || v.Plan().Image != p.Image || len(v.Receipt()) != 64 {
		t.Fatal("valid signature rejected")
	}
	for _, field := range []string{"image", "argv", "keys", "manifest", "network", "expiry", "nonce"} {
		q := p
		q.Argv = append([]string(nil), p.Argv...)
		q.Keys = append([]string(nil), p.Keys...)
		switch field {
		case "image":
			q.Image = "sha256:" + strings.Repeat("d", 64)
		case "argv":
			q.Argv[1] = "changed"
		case "keys":
			q.Keys[0] = "OTHER"
		case "manifest":
			q.Manifest = strings.Repeat("d", 64)
		case "network":
			q.Network = "host"
		case "expiry":
			q.Expires++
		case "nonce":
			q.Nonce = strings.Repeat("d", 64)
		}
		bad, _ := json.Marshal(q)
		if _, e = Verify(bad, sig, pub, now); e == nil {
			t.Fatal("unbound field: " + field)
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, e = Verify(b, sig, other, now); e == nil {
		t.Fatal("untrusted key accepted")
	}
	if _, e = Verify(b, sig, pub, now.Add(2*time.Minute)); e == nil {
		t.Fatal("expired approval accepted")
	}
	if _, e = Decode(append(b, '\n'), now); e == nil {
		t.Fatal("noncanonical plan accepted")
	}
	copyPlan := v.Plan()
	copyPlan.Keys[0] = "OTHER"
	if v.Plan().Keys[0] != "API_KEY" {
		t.Fatal("verified policy mutable")
	}
}
