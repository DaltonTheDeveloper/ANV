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
	f, e := securefs.OpenFile(path, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	if !securefs.Private(f, false) {
		return nil, Err
	}
	return Key(f)
}
