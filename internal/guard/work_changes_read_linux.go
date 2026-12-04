//go:build linux

package guard

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Every handle here has one synchronous owner. Close errors remain sticky and
// suppress the whole map; no handle is passed to a tool or reconstructed later.
type changeHandles struct {
	files  []*os.File
	roots  []*os.Root
	closed bool
	err    error
}

func (h *changeHandles) file(fd int, name string) *os.File {
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if fd < 3 || e != nil || flags&unix.FD_CLOEXEC == 0 {
		unix.Close(fd)
		h.err = Err
		return nil
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		unix.Close(fd)
		h.err = Err
		return nil
	}
	h.files = append(h.files, f)
	return f
}
func (h *changeHandles) close() error {
	if h.closed {
		return h.err
	}
	h.closed = true
	for i := len(h.files) - 1; i >= 0; i-- {
		if h.files[i].Close() != nil {
			h.err = Err
		}
	}
	for i := len(h.roots) - 1; i >= 0; i-- {
		if h.roots[i].Close() != nil {
			h.err = Err
		}
	}
	return h.err
}

func changeOpen(parent *os.File, name string, directory bool, noCross bool) (int, error) {
	flags := uint64(unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_PATH)
	if directory {
		flags |= unix.O_DIRECTORY
	}
	resolve := uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	if noCross {
		resolve |= unix.RESOLVE_NO_XDEV
	}
	return unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: flags, Resolve: resolve})
}

func readChangeCandidate(ctx context.Context, root *os.File, relative string) (data []byte, present bool, err error) {
	var handles changeHandles
	defer func() {
		if handles.close() != nil {
			err = Err
		}
		if err != nil {
			data, present = nil, false
		}
	}()
	if root == nil || !workPath(relative) || len(relative) > 4096 || len(strings.Split(relative, "/")) > 32 || ctx.Err() != nil {
		return nil, false, Err
	}
	parent := root
	parts := strings.Split(relative, "/")
	for _, component := range parts[:len(parts)-1] {
		if ctx.Err() != nil {
			return nil, false, Err
		}
		fd, e := changeOpen(parent, component, true, true)
		if e == unix.ENOENT {
			return nil, false, nil // raw lookup only; no folded validation error
		}
		if e != nil {
			return nil, false, Err
		}
		parent = handles.file(fd, "anv-change-parent")
		if parent == nil {
			return nil, false, Err
		}
	}
	if ctx.Err() != nil {
		return nil, false, Err
	}
	fd, e := changeOpen(parent, parts[len(parts)-1], false, true)
	if e == unix.ENOENT {
		return nil, false, nil
	}
	if e != nil {
		return nil, false, Err
	}
	held := handles.file(fd, "anv-change-leaf")
	meta, e := frozenStat(held)
	var rs unix.Stat_t
	if e != nil || meta.UID != 65534 || meta.GID != 65534 || unix.Fstat(int(root.Fd()), &rs) != nil || meta.Device != uint64(rs.Dev) {
		return nil, false, Err
	}
	// Open only the already pinned regular inode through our own verified proc
	// descriptor namespace. Guest names are not re-resolved for the content read.
	readFD, e := unix.Open(fmt.Sprintf("/proc/self/fd/%d", held.Fd()), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, false, Err
	}
	reader := handles.file(readFD, "anv-change-read")
	actual, e := frozenStat(reader)
	if e != nil || actual != meta || ctx.Err() != nil {
		return nil, false, Err
	}
	data, e = io.ReadAll(io.LimitReader(reader, workFileLimit+1))
	if e != nil || len(data) > workFileLimit || int64(len(data)) != meta.Size || ctx.Err() != nil || nativeFrozenCurrent(root, relative, held, meta) != nil {
		return nil, false, Err
	}
	return data, true, nil
}
