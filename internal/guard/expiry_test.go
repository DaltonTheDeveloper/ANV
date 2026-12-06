package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/approval"
)

func TestRealTrustedExpiry(t *testing.T) {
	id := os.Getenv("ANV_TEST_TRUSTED_IMAGE")
	manifest := os.Getenv("ANV_TEST_MANIFEST")
	if id == "" || manifest == "" {
		t.Skip("real trusted fixture supplied by make verify-isolation")
	}
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p := approval.Plan{Version: 1, Image: id, Argv: []string{"/probe", "hang"}, Keys: []string{"API_KEY"}, Manifest: manifest, Network: "none", Expires: time.Now().Add(5 * time.Second).Unix(), Nonce: strings.Repeat("e", 64)}
	data, _ := json.Marshal(p)
	sig, e := approval.Sign(data, private, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	verified, e := approval.Verify(data, sig, public, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	config := t.TempDir()
	list := func(all bool) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		args := []string{"ps", "--quiet", "--filter=label=org.anv.run", "--filter=ancestor=" + id}
		if all {
			args = append(args, "--all")
		}
		b, e := command(ctx, config, args...).Output()
		if e != nil {
			t.Fatal("cannot inspect trusted fixture")
		}
		return strings.TrimSpace(string(b))
	}
	if list(true) != "" {
		t.Fatal("trusted fixture already running")
	}
	parent, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	done := make(chan error, 1)
	go func() { done <- Trusted(parent, verified, map[string]string{"API_KEY": "synthetic-selected"}) }()
	completed := false
	defer func() {
		cancel()
		if !completed {
			select {
			case <-done:
			case <-time.After(12 * time.Second):
				t.Error("trusted cleanup did not complete")
			}
		}
	}()
	// Observe a real running process before expiry, rather than treating an early
	// image/setup failure as evidence that a signed execution deadline worked.
	observed := false
	for time.Now().Unix() < p.Expires-1 {
		if list(false) != "" {
			observed = true
			break
		}
		select {
		case <-done:
			completed = true
			t.Fatal("trusted fixture failed before running")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !observed {
		t.Fatal("trusted running positive control not observed")
	}
	deadline := time.Until(time.Unix(p.Expires, 0).Add(3 * time.Second))
	select {
	case e = <-done:
		completed = true
		if e == nil {
			t.Fatal("expired run reported success")
		}
		if time.Now().Unix() < p.Expires {
			t.Fatal("trusted fixture failed before expiry")
		}
	case <-time.After(deadline):
		t.Fatal("trusted execution outlived signed expiry")
	}
	if list(true) != "" {
		t.Fatal("expired trusted container still running")
	}
}
