//go:build linux

package guard

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

type linuxVolumeParent struct {
	files      [4]*os.File
	stamp      volumeParentIdentity
	name       string
	closed     bool
	closeError error
}

func dirIdentity(f *os.File, sandbox bool) (nativeDirIdentity, error) {
	i, e := readDirIdentity(f)
	if e != nil || !i.approved(sandbox) {
		return nativeDirIdentity{}, Err
	}
	return i, nil
}

func readDirIdentity(f *os.File) (nativeDirIdentity, error) {
	var st unix.Stat_t
	if f == nil || unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07000 != 0 {
		return nativeDirIdentity{}, Err
	}
	return nativeDirIdentity{Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, nil
}

func custodyDirectory(root *os.File, relative string) (*os.File, error) {
	fd, e := unix.Openat2(int(root.Fd()), relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, Err
	}
	f := os.NewFile(uintptr(fd), "anv-volume-parent")
	if f == nil {
		unix.Close(fd)
		return nil, Err
	}
	return f, nil
}

// Capture only after the first strict live-volume proof. First-mount ownership
// changes before this point remain unsupported by this custody protocol.
// No _data handle or content is opened here; unmounted parent checks are valid.
func captureVolumeParent(p *podmanServiceRoot, name string) (volumeParentCustody, error) {
	if p == nil || !kernelVolumeName(name) || !p.current() {
		return nil, Err
	}
	c := &linuxVolumeParent{name: name}
	keep := false
	defer func() {
		if !keep {
			c.close()
		}
	}()
	root, e := p.root.Open(".")
	if e != nil {
		return nil, Err
	}
	c.files[0] = root
	identities := []*nativeDirIdentity{&c.stamp.Root, &c.stamp.Graph, &c.stamp.Volumes, &c.stamp.Parent}
	for i, relative := range []string{".", "graph", "graph/volumes", "graph/volumes/" + name} {
		if i > 0 {
			c.files[i], e = custodyDirectory(root, relative)
			if e != nil {
				return nil, Err
			}
		}
		*identities[i], e = dirIdentity(c.files[i], i == 3)
		if e != nil {
			return nil, Err
		}
	}
	if !p.current() {
		return nil, Err
	}
	keep = true
	return c, nil
}

func (c *linuxVolumeParent) identity() volumeParentIdentity { return c.stamp }
func (c *linuxVolumeParent) close() {
	_ = c.closeChecked()
}

func (c *linuxVolumeParent) closeChecked() error {
	if c == nil || c.closed {
		if c != nil {
			return c.closeError
		}
		return nil
	}
	c.closed = true
	for _, f := range c.files {
		if f != nil {
			c.closeError = errors.Join(c.closeError, f.Close())
		}
	}
	return c.closeError
}

// Cleanup-only absence: the original parent inode must have been unlinked and
// the exact final name must be ENOENT below unchanged, still-present ancestry.
// No _data or workspace content handle is opened by this observation.
func (c *linuxVolumeParent) cleanupAncestryCurrent(p *podmanServiceRoot) (err error) {
	if c == nil || c.closed || p == nil || !p.current() {
		return Err
	}
	expected := []nativeDirIdentity{c.stamp.Root, c.stamp.Graph, c.stamp.Volumes}
	root, e := p.root.Open(".")
	if e != nil {
		return Err
	}
	defer func() {
		if root.Close() != nil {
			err = Err
		}
	}()
	var failure error
	for i, relative := range []string{".", "graph", "graph/volumes"} {
		held, e := dirIdentity(c.files[i], false)
		if e != nil || held != expected[i] {
			failure = Err
			break
		}
		current := root
		if i > 0 {
			current, e = custodyDirectory(root, relative)
		}
		if e != nil {
			failure = Err
			break
		}
		stamp, se := dirIdentity(current, false)
		if i > 0 && current.Close() != nil {
			failure = Err
		}
		if se != nil || stamp != expected[i] {
			failure = Err
		}
	}
	if failure != nil || !p.current() {
		return Err
	}
	return nil
}

func (c *linuxVolumeParent) absent(p *podmanServiceRoot, name string) error {
	if c == nil || c.closed || name != c.name || !kernelVolumeName(name) || c.cleanupAncestryCurrent(p) != nil {
		return Err
	}
	stamp, e := dirIdentity(c.files[3], true)
	var st unix.Stat_t
	if e != nil || stamp != c.stamp.Parent || unix.Fstat(int(c.files[3].Fd()), &st) != nil || st.Nlink != 0 {
		return Err
	}
	fd, e := unix.Openat2(int(c.files[2].Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e == nil {
		unix.Close(fd)
		return Err
	}
	if e != unix.ENOENT || c.cleanupAncestryCurrent(p) != nil {
		return Err
	}
	return nil
}
func (c *linuxVolumeParent) current(p *podmanServiceRoot, name string) error {
	if c == nil || c.closed || name != c.name {
		return Err
	}
	identities := []nativeDirIdentity{c.stamp.Root, c.stamp.Graph, c.stamp.Volumes, c.stamp.Parent}
	for i, f := range c.files {
		actual, e := dirIdentity(f, i == 3)
		if e != nil || actual != identities[i] {
			return Err
		}
	}
	now, e := captureVolumeParent(p, name)
	if e != nil {
		return Err
	}
	defer now.close()
	if now.identity() != c.stamp {
		return Err
	}
	return nil
}
