//go:build linux

package guard

import (
	"os"

	"golang.org/x/sys/unix"
)

type linuxVolumeParent struct {
	files  [4]*os.File
	stamp  volumeParentIdentity
	name   string
	closed bool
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
	if c == nil || c.closed {
		return
	}
	c.closed = true
	for _, f := range c.files {
		if f != nil {
			f.Close()
		}
	}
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
