package trustedapplication

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"os"
	"path/filepath"
)

func CreateProfile(ctx context.Context, name, key, address, user, hostKey, description, expected string) (string, error) {
	if contextOK(ctx) != nil || !aa.Digest(expected) || !localPath(name) || !localPath(key) || name == key {
		return "", Err
	}
	raw, descriptionID, e := privateRead(description, 8192)
	if e != nil {
		return "", Err
	}
	defer clear(raw)
	var d Description
	if hash(raw) != expected || canonical(raw, &d) != nil || !d.valid() {
		return "", Err
	}
	p := Profile{profileKind, address, user, hostKey, key, "", d.target()}
	// Validate all public fields before opening the transport key.
	p.KeySHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if !p.valid() {
		return "", Err
	}
	keyRaw, keyID, e := privateRead(key, 1024)
	if e != nil {
		return "", Err
	}
	defer clear(keyRaw)
	var k transportKey
	e = canonical(keyRaw, &k)
	defer clear(k.Seed)
	if e != nil || k.Kind != keyKind || len(k.Seed) != ed25519.SeedSize {
		return "", Err
	}
	p.KeySHA256 = hash(keyRaw)
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return "", Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return "", Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil || contextOK(ctx) != nil {
		return "", Err
	}
	data, e := json.Marshal(p)
	if e != nil {
		return "", Err
	}
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", Err
	}
	n, written := f.Write(data)
	synced := f.Sync()
	closed = f.Close()
	if written != nil || n != len(data) || synced != nil || closed != nil || contextOK(ctx) != nil {
		return "", Err
	}
	digest := hash(data)
	bound, e := loadProfile(name, digest)
	if e != nil {
		return "", Err
	}
	if _, e = bound.signer(); e != nil || bound.keyIdentity != keyID || !bound.current() {
		return "", Err
	}
	current, currentID, e := privateRead(description, 8192)
	if e != nil {
		return "", Err
	}
	defer clear(current)
	if currentID != descriptionID || hash(current) != expected || !bound.current() || contextOK(ctx) != nil {
		return "", Err
	}
	return digest, nil
}
