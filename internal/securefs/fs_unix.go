//go:build !windows

package securefs

import (
	"os"
	"path/filepath"
	"syscall"
)

func OpenRootFile(r *os.Root, name string, flags int, perm os.FileMode) (*os.File, error) {
	if flags != os.O_RDONLY && flags != os.O_WRONLY|os.O_CREATE|os.O_EXCL {
		return nil, Err
	}
	f, e := r.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, perm)
	if e != nil {
		return nil, Err
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || !SingleLink(f) {
		f.Close()
		return nil, Err
	}
	return f, nil
}

func Private(f *os.File, dir bool) bool {
	fi, e := f.Stat()
	if e != nil {
		return false
	}
	s, ok := fi.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Getuid()) && fi.Mode().Perm()&0077 == 0 && ((dir && fi.IsDir()) || (!dir && fi.Mode().IsRegular())) && privateFilesystem(f) && privateACL(f)
}

func SingleLink(f *os.File) bool {
	fi, e := f.Stat()
	if e != nil {
		return false
	}
	s, ok := fi.Sys().(*syscall.Stat_t)
	return ok && s.Nlink == 1
}

func MkdirPrivate(name string) error {
	if os.Mkdir(name, 0700) != nil {
		return Err
	}
	if !preparePrivateACL(name) {
		return Err
	}
	r, e := os.OpenRoot(name)
	if e != nil {
		return Err
	}
	defer r.Close()
	if !PrivateRoot(r) {
		return Err
	}
	if SyncDirectory(r) != nil {
		return Err
	}
	parent, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return Err
	}
	defer parent.Close()
	return SyncDirectory(parent)
}

func SyncDirectory(r *os.Root) error {
	f, e := r.Open(".")
	if e != nil {
		return Err
	}
	defer f.Close()
	return f.Sync()
}

func TrustedExecutable(fi os.FileInfo) bool {
	s, ok := fi.Sys().(*syscall.Stat_t)
	return ok && s.Uid == 0 && fi.Mode().IsRegular() && fi.Mode().Perm()&0022 == 0
}
