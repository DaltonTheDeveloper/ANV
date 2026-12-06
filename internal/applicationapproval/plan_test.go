package applicationapproval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testPlan(t *testing.T) (Plan, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return Plan{Kind: PlanKind, Version: 1, Root: RootBinding{"linux", "amd64", "test-root", Hash(pub), strings.Repeat("a", 64)}, WorkerProfileSHA256: strings.Repeat("b", 64), Worker: WorkerBinding{strings.Repeat("1", 32), "12345678-1234-1234-1234-123456789abc", "amd64", strings.Repeat("c", 64), strings.Repeat("d", 64)}, Backend: "docker", Image: "sha256:" + strings.Repeat("e", 64), ManifestSHA256: strings.Repeat("f", 64), Profile: Profile, Argv: []string{ApplicationPath, "--public"}, Keys: []string{"APP_A"}, Network: "none", Input: "none", Output: "discard", Artifacts: "none", ExpiresUnix: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("2", 64)}, key
}
func TestApplicationApprovalDomains(t *testing.T) {
	p, key := testPlan(t)
	raw, _ := json.Marshal(p)
	sig, e := Sign(raw, key, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	proof := Proof{raw, sig, key.Public().(ed25519.PublicKey)}
	v, e := Verify(proof, time.Now())
	if e != nil || !v.Current(time.Now()) {
		t.Fatal("positive")
	}
	for _, mutate := range []func(*Plan){func(p *Plan) { p.Kind = "anv-approval-1" }, func(p *Plan) { p.Profile = "native-binary-1" }, func(p *Plan) { p.Output = "capture" }, func(p *Plan) { p.Network = "online" }, func(p *Plan) { p.Argv[0] = "/bin/sh" }, func(p *Plan) { p.Keys = []string{"PATH"} }, func(p *Plan) { p.Keys = []string{"APP_A", "app_a"} }, func(p *Plan) { p.ExpiresUnix = time.Now().Add(time.Hour).Unix() }} {
		q, _ := testPlan(t)
		mutate(&q)
		b, _ := json.Marshal(q)
		if _, e := Sign(b, key, time.Now()); e == nil {
			t.Fatal("accepted domain mutation")
		}
	}
	for _, b := range [][]byte{append([]byte(" "), raw...), append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"version":1}`)...), bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1.0`), 1)} {
		if _, e := Decode(b, time.Now()); e == nil {
			t.Fatal("noncanonical accepted")
		}
	}
	for _, n := range []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "PYTHONPATH", "JAVA_TOOL_OPTIONS", "GODEBUG", "PATH", "HOME", "SSH_AUTH_SOCK"} {
		if DataKey(n) {
			t.Fatal("reserved name", n)
		}
	}
}
func TestApplicationSelectedEOFAndBounds(t *testing.T) {
	p, key := testPlan(t)
	raw, _ := json.Marshal(p)
	sig, _ := Sign(raw, key, time.Now())
	v, _ := Verify(Proof{raw, sig, key.Public().(ed25519.PublicKey)}, time.Now())
	r, _ := Bootstrap(v, strings.Repeat("3", 32))
	selected, e := Select(r, map[string]string{"APP_A": "synthetic\r\n日本語\n"})
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	if WriteFrame(&b, SelectedLimit, selected) != nil {
		t.Fatal("write")
	}
	frame := append([]byte(nil), b.Bytes()...)
	var got SelectedValues
	if ReadFrame(&b, SelectedLimit, &got) != nil || !got.Valid(r) || EOF(&b) != nil {
		t.Fatal("positive")
	}
	got.Clear()
	if len(got.Entries) != 0 {
		t.Fatal("clear")
	}
	for _, n := range []int{0, 1, 3, 4, len(frame) - 1} {
		var q SelectedValues
		if ReadFrame(bytes.NewReader(frame[:n]), SelectedLimit, &q) == nil {
			t.Fatal("partial accepted", n)
		}
	}
	trailing := bytes.NewReader(append(frame, 1))
	if ReadFrame(trailing, SelectedLimit, &got) != nil || EOF(trailing) == nil {
		t.Fatal("extra byte")
	}
	got.Clear()
	for _, m := range []map[string]string{{"APP_A": "ok", "APP_B": "unselected"}, {"APP_B": "wrong"}, {"APP_A": "bad\x00"}, {"APP_A": strings.Repeat("x", ValueLimit+1)}} {
		if x, e := Select(r, m); e == nil {
			x.Clear()
			t.Fatal("invalid selected")
		}
	}
}
