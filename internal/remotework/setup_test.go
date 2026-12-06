package remotework

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func setupFixture(t *testing.T) (base, key, description, hostKey string, raw []byte) {
	t.Helper()
	base = privateFixture(t)
	key = filepath.Join(base, "transport.key")
	if _, e := Keygen(key); e != nil {
		t.Fatal(e)
	}
	_, host, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(host)
	if e != nil {
		t.Fatal(e)
	}
	hostKey = base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
	d := Description{descriptionKind, strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", "amd64", strings.Repeat("b", 64), strings.Repeat("c", 64), "docker", "sha256:" + strings.Repeat("d", 64)}
	raw, e = json.Marshal(d)
	if e != nil {
		t.Fatal(e)
	}
	description = filepath.Join(base, "description.json")
	fixtureWrite(t, description, raw)
	return
}

func TestRemoteProfileExplicitPrivatePublicationAndRetention(t *testing.T) {
	base, key, description, hostKey, raw := setupFixture(t)
	name := filepath.Join(base, "profile.json")
	digest, e := CreateProfile(context.Background(), name, key, "127.0.0.1:2222", "root", hostKey, description, hash(raw))
	if e != nil || !digestString(digest, 64) {
		t.Fatal("explicit profile", e)
	}
	bound, e := loadProfile(name, digest)
	if e != nil || bound.profile.HostKey != hostKey || bound.profile.KeyPath != key || bound.profile.ConfigSHA256 != strings.Repeat("c", 64) {
		t.Fatal("profile bindings", e)
	}
	if _, e = bound.signer(); e != nil || !bound.current() {
		t.Fatal("dedicated key binding", e)
	}
	before, _ := os.ReadFile(name)
	keyBefore, _ := os.ReadFile(key)
	if hash(before) != digest || bytes.Contains(before, []byte(`"seed"`)) || bytes.Contains(before, keyBefore) {
		t.Fatal("canonical digest or transport material exposure")
	}
	if _, e = CreateProfile(context.Background(), name, key, "127.0.0.1:2222", "root", hostKey, description, hash(raw)); e == nil {
		t.Fatal("existing profile overwritten")
	}
	after, _ := os.ReadFile(name)
	keyAfter, _ := os.ReadFile(key)
	if !bytes.Equal(before, after) || !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("original input/output modified")
	}
}

func TestRemoteProfileRejectsUnapprovedDescriptionAndGrammarBeforePublication(t *testing.T) {
	for _, mode := range []string{"digest", "kind", "unknown", "newline", "duplicate", "image", "address", "host", "user", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			base, key, description, hostKey, raw := setupFixture(t)
			expected, address, user := hash(raw), "127.0.0.1:2222", "root"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "digest":
				expected = strings.Repeat("0", 64)
			case "kind":
				raw = bytes.Replace(raw, []byte(descriptionKind), []byte(profileKind), 1)
			case "unknown":
				raw = append(raw[:len(raw)-1], []byte(`,"extra":true}`)...)
			case "newline":
				raw = append(raw, '\n')
			case "duplicate":
				raw = append(raw[:len(raw)-1], []byte(`,"backend":"docker"}`)...)
			case "image":
				raw = bytes.Replace(raw, []byte("sha256:"), []byte("latest:"), 1)
			case "address":
				address = "localhost:2222"
			case "host":
				hostKey = "observed-host-not-independent-pin"
			case "user":
				user = "root\ncommand"
			case "cancel":
				cancel()
			}
			if mode != "digest" {
				expected = hash(raw)
			}
			if e := os.WriteFile(description, raw, 0600); e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(base, "new.json")
			if _, e := CreateProfile(ctx, name, key, address, user, hostKey, description, expected); e == nil {
				t.Fatal("unapproved setup accepted")
			}
			if _, e := os.Lstat(name); !os.IsNotExist(e) {
				t.Fatal("refused input published a profile")
			}
		})
	}
}

func TestRemoteProfileRefusesOtherKeyDomainsAndAliases(t *testing.T) {
	for _, mode := range []string{"raw-key", "vault-key", "signing-key", "key-alias", "description-alias", "destination-alias"} {
		t.Run(mode, func(t *testing.T) {
			base, key, description, hostKey, raw := setupFixture(t)
			name := filepath.Join(base, "profile.json")
			keyBefore, _ := os.ReadFile(key)
			switch mode {
			case "raw-key":
				if e := os.WriteFile(key, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
					t.Fatal(e)
				}
			case "vault-key", "signing-key":
				var k transportKey
				if json.Unmarshal(keyBefore, &k) != nil {
					t.Fatal("fixture")
				}
				k.Kind = mode
				b, _ := json.Marshal(k)
				if e := os.WriteFile(key, b, 0600); e != nil {
					t.Fatal(e)
				}
			default:
				// Native alias creation may be unavailable on a Windows test host;
				// positive/domain/refusal tests remain mandatory independently.
				target := key
				alias := filepath.Join(base, "alias")
				if mode == "description-alias" {
					target = description
				}
				if e := os.Symlink(target, alias); e != nil {
					t.Skip("native symlink unavailable")
				}
				if mode == "key-alias" {
					key = alias
				} else if mode == "description-alias" {
					description = alias
				} else {
					name = alias
				}
			}
			if _, e := CreateProfile(context.Background(), name, key, "127.0.0.1:2222", "root", hostKey, description, hash(raw)); e == nil {
				t.Fatal("wrong key domain/alias accepted")
			}
			if mode != "destination-alias" {
				if _, e := os.Lstat(name); !os.IsNotExist(e) {
					t.Fatal("refusal published profile")
				}
			}
		})
	}
}
