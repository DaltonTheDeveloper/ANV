//go:build linux

package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type retirementTree struct {
	files   []*os.File // root followed by each present original path component
	stamp   retirementLocator
	missing bool // only the exact final leaf may be absent
}

func (t *retirementTree) close() {
	for _, f := range t.files {
		f.Close()
	}
}
func retirementDirectory(parent *os.File, name string) (*os.File, error) {
	fd, e := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, e // preserve ENOENT only for the final known name
	}
	return os.NewFile(uintptr(fd), "anv-retirement-directory"), nil
}
func retirementMount(f *os.File) (uint64, error) {
	return retirementFSMount(f, unix.CGROUP2_SUPER_MAGIC)
}
func retirementFSMount(f *os.File, magic int64) (uint64, error) {
	var st unix.Statx_t
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || int64(fs.Type) != magic || unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &st) != nil || st.Mask&unix.STATX_MNT_ID == 0 || st.Mnt_id == 0 {
		return 0, Err
	}
	return st.Mnt_id, nil
}
func openRetirementTree(l retirementLocator, capture bool) (*retirementTree, error) {
	paths, e := retirementPaths(l.Init, l.CID)
	if e != nil || !capture && !l.valid() {
		return nil, Err
	}
	fd, e := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, workRefused("retirement cgroup root open: " + e.Error())
	}
	t := &retirementTree{files: []*os.File{os.NewFile(uintptr(fd), "anv-retirement-root")}, stamp: l}
	keep := false
	defer func() {
		if !keep {
			t.close()
		}
	}()
	t.stamp.Root, e = dirIdentity(t.files[0], false)
	if e != nil {
		return nil, Err
	}
	t.stamp.MountID, e = retirementMount(t.files[0])
	if e != nil || !capture && (t.stamp.Root != l.Root || t.stamp.MountID != l.MountID) {
		return nil, workRefused("retirement cgroup root identity/mount")
	}
	self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return nil, Err
	}
	mounts, e := kernelRead(self, "mountinfo", 131072)
	self.Close()
	device := fmt.Sprintf("%d:%d", unix.Major(t.stamp.Root.Device), unix.Minor(t.stamp.Root.Device))
	if e != nil || kernelCgroupMount(mounts, device) != nil {
		return nil, workRefused("retirement full cgroup root mapping")
	}
	t.stamp.Nodes = make([]retirementNode, len(paths))
	for n, relative := range paths {
		part := relative[strings.LastIndexByte(relative, '/')+1:]
		f, e := retirementDirectory(t.files[len(t.files)-1], part)
		if e != nil {
			if !capture && n == len(paths)-1 && errors.Is(e, unix.ENOENT) {
				t.missing = true
				t.stamp.Nodes[n] = l.Nodes[n]
				break
			}
			return nil, workRefused(fmt.Sprintf("retirement cgroup component%d open: %v", n, e))
		}
		t.files = append(t.files, f)
		i, e := dirIdentity(f, false)
		mount, me := retirementMount(f)
		if e != nil || me != nil || mount != t.stamp.MountID || i.Device != t.stamp.Root.Device || !capture && i != l.Nodes[n].Identity {
			return nil, workRefused(fmt.Sprintf("retirement cgroup component%d identity/mount", n))
		}
		t.stamp.Nodes[n] = retirementNode{Relative: relative, Identity: i}
	}
	if !t.stamp.valid() {
		return nil, Err
	}
	keep = true
	return t, nil
}

// Check both held objects and a second full named traversal. A missing/replaced
// ancestor never turns into leaf absence. Mount ID is required, with no fallback.
func (t *retirementTree) current() error {
	for n, f := range t.files {
		want := t.stamp.Root
		if n > 0 {
			want = t.stamp.Nodes[n-1].Identity
		}
		i, e := dirIdentity(f, false)
		mount, me := retirementMount(f)
		if e != nil || me != nil || i != want || mount != t.stamp.MountID {
			return Err
		}
	}
	fresh, e := openRetirementTree(t.stamp, false)
	if e != nil {
		return Err
	}
	defer fresh.close()
	if fresh.missing != t.missing {
		return Err
	}
	return nil
}

func captureNativeRetirement(b v2Binding, cid string, identity kernelIdentity, lifetime kernelLifetime) (retirementLocator, error) {
	live, ok := lifetime.(*linuxKernelLifetime)
	if !ok || live.current(identity) != nil || !b.valid() {
		return retirementLocator{}, Err
	}
	l := retirementLocator{Domain: retirementDomain, Binding: b, CID: cid, Init: identity}
	t, e := openRetirementTree(l, true)
	if e != nil {
		return retirementLocator{}, e
	}
	defer t.close()
	held, e := live.cgroup.Open(".")
	if e != nil {
		return retirementLocator{}, Err
	}
	defer held.Close()
	i, e := dirIdentity(held, false)
	mount, me := retirementMount(held)
	if e != nil || me != nil || i != t.stamp.Nodes[len(t.stamp.Nodes)-1].Identity || mount != t.stamp.MountID || live.current(identity) != nil || t.current() != nil {
		return retirementLocator{}, workRefused("retirement original live cgroup custody")
	}
	return t.stamp, nil
}

func retirementRead(root *os.File, name string, magic int64, limit int64) ([]byte, error) {
	fd, e := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, Err
	}
	f := os.NewFile(uintptr(fd), "anv-retirement-metadata")
	defer f.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || unix.Fstatfs(fd, &fs) != nil || int64(fs.Type) != magic {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, Err
	}
	return b, nil
}
func retirementInit(i kernelIdentity) (bool, error) {
	if i.PID <= 1 || int64(i.PID) > 2147483647 || !canonicalBirth(i.Birth) {
		return false, Err
	}
	fd, e := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return false, Err
	}
	root := os.NewFile(uintptr(fd), "anv-retirement-proc")
	defer root.Close()
	stamp, e := dirIdentity(root, false)
	mount, me := retirementFSMount(root, unix.PROC_SUPER_MAGIC)
	if e != nil || me != nil {
		return false, workRefused("retirement native proc root identity/mount")
	}
	current := func() error {
		self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
		if e != nil {
			return Err
		}
		mounts, e := kernelRead(self, "mountinfo", 131072)
		_, be := kernelBirth(self, os.Getpid())
		self.Close()
		device := fmt.Sprintf("%d:%d", unix.Major(stamp.Device), unix.Minor(stamp.Device))
		if e != nil || be != nil || retirementProcMount(mounts, device) != nil {
			return workRefused("retirement full visible proc mapping")
		}
		freshFD, e := unix.Open("/proc", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return Err
		}
		fresh := os.NewFile(uintptr(freshFD), "anv-retirement-proc-current")
		defer fresh.Close()
		i, e := dirIdentity(fresh, false)
		m, me := retirementFSMount(fresh, unix.PROC_SUPER_MAGIC)
		if e != nil || me != nil || i != stamp || m != mount {
			return workRefused("retirement changed proc mapping")
		}
		return nil
	}
	if e := current(); e != nil {
		return false, e
	}
	p, e := retirementDirectory(root, strconv.Itoa(i.PID))
	if e != nil {
		if errors.Is(e, unix.ENOENT) {
			return true, current()
		}
		return false, workRefused("retirement known init directory: " + e.Error())
	}
	defer p.Close()
	stat, e := retirementRead(p, "stat", unix.PROC_SUPER_MAGIC, 16384)
	if e != nil {
		return false, workRefused("retirement known init stat read") // racing exits stay Unknown
	}
	if e := current(); e != nil {
		return false, e
	}
	return retirementStat(stat, i.PID, i.Birth)
}
func retirementDomainState(t *retirementTree) (string, error) {
	if t.missing {
		return "absent", nil
	}
	f := t.files[len(t.files)-1]
	typeBytes, e := retirementRead(f, "cgroup.type", unix.CGROUP2_SUPER_MAGIC, 64)
	if e != nil || string(typeBytes) != "domain\n" {
		return "", Err
	}
	events, e := retirementRead(f, "cgroup.events", unix.CGROUP2_SUPER_MAGIC, 4096)
	if e != nil {
		return "", Err
	}
	empty, e := retirementEvents(events)
	if e != nil {
		return "", Err
	}
	if !empty {
		return "populated", nil
	}
	// populated=0 covers descendants; the direct membership check additionally
	// refuses an inconsistent/racing empty observation. No descendant scan.
	procs, e := retirementRead(f, "cgroup.procs", unix.CGROUP2_SUPER_MAGIC, 4096)
	if e != nil || len(bytes.TrimSpace(procs)) != 0 {
		return "", Err
	}
	return "empty", nil
}
func observeNativeRetirement(l retirementLocator) (retirementObservation, error) {
	if !l.valid() {
		return retirementObservation{}, Err
	}
	t, e := openRetirementTree(l, false)
	if e != nil {
		return retirementObservation{}, e
	}
	defer t.close()
	sample := func() (retirementObservation, error) {
		init, e := retirementInit(l.Init)
		if e != nil {
			return retirementObservation{}, e
		}
		domain, e := retirementDomainState(t)
		if e != nil {
			return retirementObservation{}, workRefused("retirement cgroup domain metadata")
		}
		if e := t.current(); e != nil {
			return retirementObservation{}, workRefused("retirement changed cgroup tree")
		}
		return retirementObservation{InitRetired: init, Domain: domain, RetiredSnapshot: init && (domain == "empty" || domain == "absent")}, nil
	}
	first, e := sample()
	if e != nil {
		return retirementObservation{}, e
	}
	last, e := sample()
	if e != nil {
		return retirementObservation{}, e
	}
	if first != last {
		return retirementObservation{}, workRefused("retirement changed snapshots")
	}
	return last, nil
}
