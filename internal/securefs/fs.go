// Package securefs supplies native no-follow file access and private storage.
// Owner-controlled parent directories and a trusted host remain prerequisites.
package securefs

import (
	"errors"
	"os"
	"path/filepath"
)

var Err = errors.New("secure filesystem operation refused")

// OpenFile pins the containing directory, then opens the final name without
// following a link. Only read-only or exclusive-create access is exposed.
func OpenFile(name string, flags int, perm os.FileMode) (*os.File, error) {
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return nil, Err
	}
	defer r.Close()
	return OpenRootFile(r, filepath.Base(name), flags, perm)
}

func PrivateRoot(r *os.Root) bool {
	f, e := r.Open(".")
	if e != nil {
		return false
	}
	defer f.Close()
	return Private(f, true)
}
