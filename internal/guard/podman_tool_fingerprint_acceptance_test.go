package guard

// Actual selected native tools; no resource mutation or original byte export.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPodmanToolFingerprintParity(t *testing.T) {
	name := os.Getenv("ANV_PODMAN_SERVICE_PROFILE")
	if name == "" {
		t.Skip("actual controlled synthetic service required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, name)
	if e != nil {
		t.Fatal("actual parity selected service", e)
	}
	defer a.close()
	rows := map[string]any{}
	seccompMatches := false
	for _, key := range []string{"podman", "conmon", "runtime", "seccomp"} {
		want := a.provision.profile.Tools[key]
		full, raw, e := serviceToolFingerprint(want.Path, key != "seccomp")
		if e != nil || full != want || serviceDigest(raw) != want.SHA256 {
			t.Fatal("actual full-byte selected fingerprint", key)
		}
		for n := 0; n < 2; n++ {
			streamed, e := currentServiceToolFingerprint(want.Path, key != "seccomp")
			if e != nil || streamed != full {
				t.Fatal("actual fresh stream/full metadata and hash parity", key)
			}
		}
		if key == "seccomp" {
			copied, e := a.provision.read("seccomp.json", 2<<20)
			if e != nil || !json.Valid(raw) || !bytes.Equal(copied, raw) {
				t.Fatal("nonexecutable policy original bytes/copy changed")
			}
			seccompMatches = true
		}
		// Change only the synthetic expected digest, never installed tool bytes.
		changed := want
		if changed.SHA256[0] == '0' {
			changed.SHA256 = "1" + changed.SHA256[1:]
		} else {
			changed.SHA256 = "0" + changed.SHA256[1:]
		}
		a.provision.profile.Tools[key] = changed
		refused := a.provision.validate() != nil
		a.provision.profile.Tools[key] = want
		if !refused || a.current(ctx) != nil {
			t.Fatal("actual wrong expected tool hash refusal/restoration", key)
		}
		rows[key] = map[string]any{"fingerprint": full, "raw_bytes": len(raw), "two_fresh_streams_match": true, "wrong_expected_hash_refused": refused}
	}
	if ctx.Err() != nil || !seccompMatches {
		t.Fatal("actual tool parity deadline/policy positive")
	}
	result, e := json.Marshal(map[string]any{"classification": "NATIVE_FRESH_TOOL_HASH_PARITY_ONLY", "service_identity_sha256": a.identity, "tools": rows, "seccomp_original_copy_matches": seccompMatches, "resource_requests_submitted": 0, "workspace_admission": false, "provider_order_qualified": false, "full_product_completion": false})
	if e != nil {
		t.Fatal(e)
	}
	fmt.Println("ANV_TOOL_FINGERPRINT_PARITY=" + string(result))
}
