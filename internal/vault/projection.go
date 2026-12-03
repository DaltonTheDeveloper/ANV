package vault

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

// Projection carries an authenticated private exclusion policy into the owner
// snapshot operation. It exposes neither keys, raw data nor secret fingerprints.
// The returned object is never passed to an agent/backend.
type Projection struct {
	r                                       *os.Root
	sourceIdentity                          string
	originals                               []originalExclusion
	privateIdentity, privatePath, sourceOS  string
	unlockSHA256, signingSHA256, seedSHA256 string
}

type originalExclusion struct {
	relative, identity, rawSHA256 string
}

func NewProjection(r *os.Root, key []byte) (*Projection, error) {
	_, _, archive, e := loadGeneration(r, key, false)
	if e != nil || archive == nil {
		return nil, Err
	}
	defer archive.clear()
	id, e := securefs.RootIdentity(r)
	if e != nil {
		return nil, Err
	}
	private, e := securefs.CanonicalDirectory(r.Name())
	if e != nil {
		return nil, Err
	}
	signing, e := signingPrivate(r)
	if e != nil {
		return nil, Err
	}
	defer clear(signing)
	originals := make([]originalExclusion, 0, len(archive.originals()))
	for _, original := range archive.originals() {
		originals = append(originals, originalExclusion{original.Relative, original.Identity, hash(original.Raw)})
	}
	return &Projection{r: r, sourceIdentity: archive.SourceIdentity, originals: originals, privateIdentity: id, privatePath: private, sourceOS: archive.SourceOS, unlockSHA256: hash(key), signingSHA256: hash(signing), seedSHA256: hash(signing[:ed25519.SeedSize])}, nil
}

func (p *Projection) Validate(source *os.Root, dest string) error {
	if p == nil || runtime.GOOS != p.sourceOS {
		return Err
	}
	id, e := securefs.RootIdentity(source)
	if e != nil || id != p.sourceIdentity {
		return Err
	}
	// Re-evaluate geometry at staging time; never trust an archived path alone.
	inside, e := securefs.BeneathIdentity(p.privatePath, id)
	if e != nil || inside {
		return Err
	}
	newPath, e := securefs.NewPath(dest)
	if e != nil {
		return Err
	}
	inside, e = securefs.BeneathIdentity(filepath.Dir(newPath), p.privateIdentity)
	if e != nil || inside {
		return Err
	}
	return nil
}

func (p *Projection) Allow(name string, f *os.File, copied []byte) error {
	id, e := securefs.Identity(f)
	fingerprint := hash(copied)
	if e != nil || fingerprint == p.unlockSHA256 || fingerprint == p.signingSHA256 || fingerprint == p.seedSHA256 {
		return Err
	}
	for _, original := range p.originals {
		if id == original.identity || name == original.relative || runtime.GOOS == "windows" && strings.EqualFold(name, original.relative) || fingerprint == original.rawSHA256 {
			return Err
		}
	}
	return nil
}

func (p *Projection) Attest(manifest []byte) ([]byte, error) {
	private, e := signingPrivate(p.r)
	if e != nil || len(private) != ed25519.PrivateKeySize {
		return nil, Err
	}
	defer clear(private)
	return ed25519.Sign(ed25519.PrivateKey(private), append([]byte("ANV-PROJECTION-1\n"), manifest...)), nil
}
