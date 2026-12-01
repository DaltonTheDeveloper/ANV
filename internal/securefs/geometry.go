package securefs

import (
	"os"
	"path/filepath"
	"strings"
)

// RelativeFile refuses all link components, not just the final component.
// Roots and their parent namespaces remain owner-controlled prerequisites.
func RelativeFile(r *os.Root, name string) (*os.File, error) {
	if !RelativeName(name) {
		return nil, Err
	}
	parts := strings.Split(name, "/")
	for i := range parts {
		fi, e := r.Lstat(strings.Join(parts[:i+1], "/"))
		if e != nil || fi.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !fi.IsDir() {
			return nil, Err
		}
	}
	return OpenRootFile(r, name, os.O_RDONLY, 0)
}

func RelativeName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return false
	}
	for _, c := range strings.Split(name, "/") {
		if c == "" || c == "." || c == ".." || strings.TrimRight(c, ". ") != c {
			return false
		}
	}
	return true
}

func CanonicalDirectory(name string) (string, error) {
	a, e := filepath.Abs(name)
	if e != nil {
		return "", Err
	}
	a, e = filepath.EvalSymlinks(a)
	if e != nil {
		return "", Err
	}
	fi, e := os.Stat(a)
	if e != nil || !fi.IsDir() {
		return "", Err
	}
	return a, nil
}

// NewPath resolves the existing parent, refuses replacement and returns an
// absolute destination. It never creates or repairs a parent directory.
func NewPath(name string) (string, error) {
	a, e := filepath.Abs(name)
	if e != nil || !RelativeName(filepath.Base(a)) {
		return "", Err
	}
	p, e := CanonicalDirectory(filepath.Dir(a))
	if e != nil {
		return "", Err
	}
	a = filepath.Join(p, filepath.Base(a))
	if _, e = os.Lstat(a); !os.IsNotExist(e) {
		return "", Err
	}
	return a, nil
}

func RootIdentity(r *os.Root) (string, error) {
	f, e := r.Open(".")
	if e != nil {
		return "", Err
	}
	defer f.Close()
	return Identity(f)
}

// BeneathIdentity checks native identities of all resolved directory ancestors.
// This catches case aliases, junction-resolved paths and alternate spellings.
func BeneathIdentity(directory, identity string) (bool, error) {
	p, e := CanonicalDirectory(directory)
	if e != nil {
		return false, Err
	}
	for {
		r, e := os.OpenRoot(p)
		if e != nil {
			return false, Err
		}
		id, e := RootIdentity(r)
		r.Close()
		if e != nil {
			return false, Err
		}
		if id == identity {
			return true, nil
		}
		next := filepath.Dir(p)
		if next == p {
			return false, nil
		}
		p = next
	}
}
