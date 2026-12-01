// Package approval verifies owner signatures on exact, bounded trusted-run plans.
package approval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
)

var Err = errors.New("approval refused")
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var name = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type Plan struct {
	Version  int      `json:"version"`
	Image    string   `json:"image"`
	Argv     []string `json:"argv"`
	Keys     []string `json:"keys"`
	Manifest string   `json:"manifest_sha256"`
	Network  string   `json:"network"`
	Expires  int64    `json:"expires_unix"`
	Nonce    string   `json:"nonce"`
}

// Verified cannot be constructed by decoding untrusted JSON. It contains only
// public policy. Callers must pin the owner public key outside the agent boundary.
type Verified struct {
	plan    Plan
	receipt string
}

func (v Verified) Plan() Plan {
	p := v.plan
	p.Argv = append([]string(nil), p.Argv...)
	p.Keys = append([]string(nil), p.Keys...)
	return p
}
func (v Verified) Receipt() string { return v.receipt }
func validate(p Plan, now time.Time) error {
	if p.Version != 1 || !strings.HasPrefix(p.Image, "sha256:") || !digest.MatchString(strings.TrimPrefix(p.Image, "sha256:")) || !digest.MatchString(p.Manifest) || !digest.MatchString(p.Nonce) || p.Network != "none" || p.Expires <= now.Unix() || p.Expires > now.Add(time.Hour).Unix() || len(p.Argv) < 1 || len(p.Argv) > 128 || !strings.HasPrefix(p.Argv[0], "/") || len(p.Keys) == 0 || len(p.Keys) > 128 {
		return Err
	}
	total := 0
	for _, a := range p.Argv {
		total += len(a)
		if strings.ContainsRune(a, 0) {
			return Err
		}
	}
	if total > 16384 {
		return Err
	}
	for i, k := range p.Keys {
		if !name.MatchString(k) || k == "PATH" || (i > 0 && p.Keys[i-1] >= k) {
			return Err
		}
	}
	return nil
}
func Decode(data []byte, now time.Time) (Plan, error) {
	var p Plan
	if len(data) > 65536 {
		return p, Err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || validate(p, now) != nil {
		return Plan{}, Err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return Plan{}, Err
	}
	// Require canonical representation: duplicate fields, whitespace variants and
	// alternate encodings cannot create different signed/rendered interpretations.
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(data, canonical) {
		return Plan{}, Err
	}
	return p, nil
}
func Sign(data []byte, private ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if _, e := Decode(data, now); e != nil || len(private) != ed25519.PrivateKeySize {
		return nil, Err
	}
	return ed25519.Sign(private, append([]byte("ANV-APPROVAL-1\n"), data...)), nil
}
func Verify(data, sig []byte, public ed25519.PublicKey, now time.Time) (Verified, error) {
	p, e := Decode(data, now)
	if e != nil || len(public) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return Verified{}, Err
	}
	if !ed25519.Verify(public, append([]byte("ANV-APPROVAL-1\n"), data...), sig) {
		return Verified{}, Err
	}
	sum := sha256.Sum256(append(append([]byte(nil), data...), sig...))
	return Verified{p, hex.EncodeToString(sum[:])}, nil
}

// Current refuses expired and uninitialized capabilities at the execution boundary.
func (v Verified) Current(now time.Time) bool {
	return digest.MatchString(v.receipt) && validate(v.plan, now) == nil
}
