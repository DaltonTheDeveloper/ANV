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
	r                                                             *os.Root
	sourceIdentity, originalRelative, originalIdentity, rawSHA256 string
	privateIdentity, privatePath, sourceOS                        string
}

func NewProjection(r *os.Root, key []byte) (*Projection, error) {
	_, _, archive, e := loadGeneration(r, key, false)
	if e != nil || archive == nil {
		return nil, Err
	}
	defer clear(archive.Raw)
	id, e := securefs.RootIdentity(r)
	if e != nil {
		return nil, Err
	}
	private, e := securefs.CanonicalDirectory(r.Name())
	if e != nil {
		return nil, Err
	}
	return &Projection{r, archive.SourceIdentity, archive.OriginalRelative, archive.OriginalIdentity, hash(archive.Raw), id, private, archive.SourceOS}, nil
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
	if e != nil || id == p.originalIdentity || name == p.originalRelative || runtime.GOOS == "windows" && strings.EqualFold(name, p.originalRelative) || hash(copied) == p.rawSHA256 {
		return Err
	}
	return nil
}

func (p *Projection) Attest(manifest []byte) ([]byte, error) {
	private, e := read(p.r, "owner.key")
	if e != nil || len(private) != ed25519.PrivateKeySize {
		return nil, Err
	}
	defer clear(private)
	public, e := read(p.r, "owner.pub")
	if e != nil || !ed25519.PrivateKey(private).Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(public)) {
		return nil, Err
	}
	return ed25519.Sign(ed25519.PrivateKey(private), append([]byte("ANV-PROJECTION-1\n"), manifest...)), nil
}
