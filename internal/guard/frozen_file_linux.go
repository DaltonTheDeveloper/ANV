//go:build linux

package guard

import (
	"golang.org/x/sys/unix"
	"os"
)

func frozenStat(f *os.File) (frozenFileIdentity, error) {
	var st unix.Stat_t
	if f == nil || unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07000 != 0 || st.Nlink != 1 || st.Size < 0 || st.Size > workFileLimit {
		return frozenFileIdentity{}, Err
	}
	return frozenFileIdentity{Device: uint64(st.Dev), Inode: st.Ino, Links: uint64(st.Nlink), Size: st.Size, UID: st.Uid, GID: st.Gid, Mode: st.Mode, MtimeSeconds: st.Mtim.Sec, MtimeNanos: st.Mtim.Nsec, CtimeSeconds: st.Ctim.Sec, CtimeNanos: st.Ctim.Nsec}, nil
}
func nativeFrozenCandidate(root *os.File, relative string) (*os.File, frozenFileIdentity, error) {
	if root == nil || !workPath(relative) {
		return nil, frozenFileIdentity{}, Err
	}
	fd, e := unix.Openat2(int(root.Fd()), relative, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, frozenFileIdentity{}, Err
	}
	f := os.NewFile(uintptr(fd), "anv-frozen-candidate")
	if f == nil {
		unix.Close(fd)
		return nil, frozenFileIdentity{}, Err
	}
	meta, e := frozenStat(f)
	var rs unix.Stat_t
	if e != nil || unix.Fstat(int(root.Fd()), &rs) != nil || rs.Mode&unix.S_IFMT != unix.S_IFDIR || meta.Device != uint64(rs.Dev) {
		f.Close()
		return nil, frozenFileIdentity{}, Err
	}
	return f, meta, nil
}
func nativeFrozenCurrent(root *os.File, relative string, held *os.File, want frozenFileIdentity) error {
	meta, e := frozenStat(held)
	if e != nil || meta != want {
		return Err
	}
	f, current, e := nativeFrozenCandidate(root, relative)
	if e != nil {
		return Err
	}
	defer f.Close()
	if current != want {
		return Err
	}
	return nil
}
