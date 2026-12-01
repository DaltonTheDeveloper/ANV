package securefs

import (
	"golang.org/x/sys/unix"
	"os"
)

// Private vaults require known local POSIX permission semantics. In particular,
// WSL2 DrvFS/9P mode metadata does not establish privacy against Windows users.
// Public inert refs may live there; private storage must remain on Linux ext4.
func privateFilesystem(f *os.File) bool {
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil {
		return false
	}
	switch uint64(fs.Type) {
	case 0xef53, 0x9123683e, 0x58465342, 0x01021994, 0x794c7630, 0x2fc12fc1, 0x31534653, 0xf2f52010:
		return true // ext, btrfs, xfs, tmpfs, overlayfs, zfs, jfs, f2fs
	default:
		return false
	}
}
