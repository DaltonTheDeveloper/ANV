package vault

import (
	"crypto/rand"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"os"
	"path/filepath"
)

// GenerateKeyFile creates a random key only in existing private storage. No
// bytes are returned/printed, and an existing file can never be replaced.
func GenerateKeyFile(path string) error {
	r, e := PrivateRoot(filepath.Dir(path))
	if e != nil {
		return Err
	}
	defer r.Close()
	key := make([]byte, 32)
	defer clear(key)
	if _, e = rand.Read(key); e != nil {
		return Err
	}
	return privateWrite(r, filepath.Base(path), key)
}
func KeyFile(path string) ([]byte, error) {
	return keyFile(path, "")
}

// KeyFileForSource additionally requires the actual pinned key parent to be
// outside the declared project. The check happens while the owner key path is
// known, before command recursion, and before any destination is created.
func KeyFileForSource(path, source string) ([]byte, error) {
	if source == "" {
		return nil, Err
	}
	return keyFile(path, source)
}

func keyFile(path, source string) ([]byte, error) {
	parent, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, Err
	}
	defer parent.Close()
	if source != "" {
		src, e := os.OpenRoot(source)
		if e != nil {
			return nil, Err
		}
		defer src.Close()
		sourceID, e := securefs.RootIdentity(src)
		if e != nil {
			return nil, Err
		}
		canonical, e := securefs.CanonicalDirectory(filepath.Dir(path))
		if e != nil {
			return nil, Err
		}
		actualParent, e := os.OpenRoot(canonical)
		if e != nil {
			return nil, Err
		}
		actualID, ae := securefs.RootIdentity(actualParent)
		actualParent.Close()
		pinnedID, pe := securefs.RootIdentity(parent)
		inside, be := securefs.BeneathIdentity(canonical, sourceID)
		if ae != nil || pe != nil || be != nil || actualID != pinnedID || inside {
			return nil, Err
		}
	}
	f, e := securefs.OpenRootFile(parent, filepath.Base(path), os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	if !securefs.Private(f, false) {
		return nil, Err
	}
	return Key(f)
}
