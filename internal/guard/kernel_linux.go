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

func kernelRoot(path string, magic int64) (*os.Root, error) {
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, Err
	}
	f, e := r.Open(".")
	if e != nil {
		r.Close()
		return nil, Err
	}
	var fs unix.Statfs_t
	e = unix.Fstatfs(int(f.Fd()), &fs)
	f.Close()
	if e != nil || int64(fs.Type) != magic {
		r.Close()
		return nil, Err
	}
	return r, nil
}
func kernelRead(r *os.Root, name string, limit int64) ([]byte, error) {
	f, e := r.Open(name)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, Err
	}
	return b, nil
}
func kernelBirth(r *os.Root, pid int) (string, error) {
	b, e := kernelRead(r, "stat", 16384)
	if e != nil || !bytes.HasPrefix(b, []byte(strconv.Itoa(pid)+" (")) {
		return "", Err
	}
	end := bytes.LastIndexByte(b, ')')
	if end < 0 {
		return "", Err
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return "", Err
	}
	if _, e := strconv.ParseUint(fields[19], 10, 64); e != nil {
		return "", Err
	}
	return fields[19], nil
}
func pidfdLive(fd int) bool {
	return pidfdLiveUsing(fd, unix.Poll)
}

const pidfdPollAttempts = 8

// A signal interruption is not a process event or a successful measurement.
// Repeat only that read-only zero-timeout syscall, on the same owned fd, with
// a fresh result frame and a finite bound. No earlier interrupted result grants
// liveness; events, other errors and bound exhaustion still refuse.
func pidfdLiveUsing(fd int, poll func([]unix.PollFd, int) (int, error)) bool {
	if fd < 0 || int(int32(fd)) != fd || poll == nil {
		return false
	}
	for attempt := 0; attempt < pidfdPollAttempts; attempt++ {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := poll(p, 0)
		if p[0].Revents != 0 {
			return false
		}
		if e == unix.EINTR {
			continue
		}
		return e == nil && n == 0
	}
	return false
}
func kernelNamespaceMapping(peerPID int) error {
	if peerPID < 1 {
		return Err
	}
	self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	defer self.Close()
	// A proc mount from another PID namespace can interpret numeric PIDs
	// differently. Its own stat PID must agree with the caller's native PID.
	if _, e := kernelBirth(self, os.Getpid()); e != nil {
		return Err
	}
	for _, ns := range []string{"pid", "mnt", "user", "cgroup"} {
		own, e := self.Readlink("ns/" + ns)
		peer, pe := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", peerPID, ns))
		if e != nil || pe != nil || own != peer || own == "" {
			return Err
		}
	}
	// Same mount namespace alone does not exclude an observer chroot.
	own, e := os.Stat("/")
	peer, pe := os.Stat(fmt.Sprintf("/proc/%d/root", peerPID))
	if e != nil || pe != nil || !own.IsDir() || !peer.IsDir() || !os.SameFile(own, peer) {
		return Err
	}
	return nil
}
func verifyKernelIdentity(identity kernelIdentity) error {
	if identity.PID < 1 || identity.Birth == "" {
		return Err
	}
	r, e := kernelRoot(fmt.Sprintf("/proc/%d", identity.PID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	defer r.Close()
	birth, e := kernelBirth(r, identity.PID)
	if e != nil || birth != identity.Birth {
		return Err
	}
	b, e := kernelRead(r, "cgroup", 4096)
	if e != nil || string(bytes.TrimSuffix(b, []byte("\n"))) != "0::"+identity.Cgroup {
		return Err
	}
	return nil
}
func openKernelVolume(p *podmanServiceRoot, name string) (*os.File, error) {
	if !kernelVolumeName(name) || !p.current() {
		return nil, Err
	}
	// Private root-owned profile/graph and root-owned nonwritable volumes
	// protect host reachability. Podman4.9.3 itself owns its named0700 parent
	// as configured UID/GID65534; that parent is never mounted into an agent.
	for _, rel := range []string{"graph", "graph/volumes"} {
		fi, e := p.root.Lstat(rel)
		if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return nil, Err
		}
		f, e := p.root.Open(rel)
		if e != nil {
			return nil, Err
		}
		var st unix.Stat_t
		e = unix.Fstat(int(f.Fd()), &st)
		f.Close()
		if e != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			return nil, Err
		}
	}
	rel := "graph/volumes/" + name
	parentInfo, e := p.root.Lstat(rel)
	if e != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return nil, Err
	}
	parent, e := p.root.OpenRoot(rel)
	if e != nil {
		return nil, Err
	}
	defer parent.Close()
	pf, e := parent.Open(".")
	if e != nil {
		return nil, Err
	}
	actualParent, e := pf.Stat()
	var ps unix.Stat_t
	pe := unix.Fstat(int(pf.Fd()), &ps)
	pf.Close()
	if e != nil || pe != nil || !os.SameFile(parentInfo, actualParent) || ps.Mode&07777 != 0700 || ps.Uid != 65534 || ps.Gid != 65534 {
		return nil, Err
	}
	fi, e := parent.Lstat("_data")
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, Err
	}
	f, e := parent.Open("_data")
	if e != nil {
		return nil, Err
	}
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) {
		f.Close()
		return nil, Err
	}
	if _, e := kernelVolumeDevice(f); e != nil {
		f.Close()
		return nil, Err
	}
	return f, nil
}
func kernelVolumeCurrent(p *podmanServiceRoot, name string, expected *os.File) error {
	f, e := openKernelVolume(p, name)
	if e != nil {
		return Err
	}
	defer f.Close()
	before, e := expected.Stat()
	after, ae := f.Stat()
	if e != nil || ae != nil || !os.SameFile(before, after) {
		return Err
	}
	return nil
}
func kernelVolumeDevice(f *os.File) (string, error) {
	if f == nil {
		return "", Err
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(f.Fd()), &st) != nil || unix.Fstatfs(int(f.Fd()), &fs) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != 65534 || st.Gid != 65534 || fs.Type != unix.TMPFS_MAGIC || fs.Bsize <= 0 || uint64(fs.Blocks) != 134217728/uint64(fs.Bsize) || 134217728%uint64(fs.Bsize) != 0 {
		return "", Err
	}
	return fmt.Sprintf("%d:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev))), nil
}

type linuxKernelLifetime struct {
	pidfd        int
	proc, cgroup *os.Root
	closed       bool
	closeError   error
}

func (l *linuxKernelLifetime) close() {
	_ = l.closeChecked()
}

func (l *linuxKernelLifetime) closeChecked() error {
	if l == nil || l.closed {
		if l != nil {
			return l.closeError
		}
		return nil
	}
	l.closed = true
	if l.cgroup != nil {
		l.closeError = errors.Join(l.closeError, l.cgroup.Close())
	}
	if l.proc != nil {
		l.closeError = errors.Join(l.closeError, l.proc.Close())
	}
	l.closeError = errors.Join(l.closeError, unix.Close(l.pidfd))
	return l.closeError
}
func (l *linuxKernelLifetime) current(identity kernelIdentity) error {
	if l == nil || l.closed || !pidfdLive(l.pidfd) || l.proc == nil || l.cgroup == nil {
		return Err
	}
	birth, e := kernelBirth(l.proc, identity.PID)
	cg, ce := kernelRead(l.proc, "cgroup", 4096)
	members, me := kernelRead(l.cgroup, "cgroup.procs", 4096)
	if e != nil || ce != nil || me != nil || birth != identity.Birth || string(bytes.TrimSuffix(cg, []byte("\n"))) != "0::"+identity.Cgroup || kernelMembers(members, identity.PID) != nil {
		return Err
	}
	current, e := kernelRoot("/sys/fs/cgroup"+identity.Cgroup, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	defer current.Close()
	f, e := current.Open(".")
	if e != nil {
		return Err
	}
	defer f.Close()
	held, e := l.cgroup.Open(".")
	if e != nil {
		return Err
	}
	defer held.Close()
	a, e := f.Stat()
	b, be := held.Stat()
	if e != nil || be != nil || !os.SameFile(a, b) {
		return Err
	}
	return nil
}
func measureKernel(pid int, id string, volume *os.File, expected *kernelIdentity, paused bool) (kernelMeasurement, kernelLifetime, error) {
	refuse := func(phase string) (kernelMeasurement, kernelLifetime, error) {
		return kernelMeasurement{}, nil, workRefused("native kernel " + phase)
	}
	if os.Geteuid() != 0 || pid < 1 || !regexpContainerID(id) {
		return refuse("requires exact rootful process")
	}
	device, e := kernelVolumeDevice(volume)
	if e != nil {
		return refuse("memory volume inode/filesystem")
	}
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return refuse("pidfd unavailable")
	}
	lifetime := &linuxKernelLifetime{pidfd: fd}
	keep := false
	defer func() {
		if !keep {
			lifetime.close()
		}
	}()
	if !pidfdLive(fd) {
		return refuse("process exited")
	}
	r, e := kernelRoot(fmt.Sprintf("/proc/%d", pid), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return refuse("proc filesystem")
	}
	lifetime.proc = r
	birth, e := kernelBirth(r, pid)
	if e != nil {
		return refuse("process birth")
	}
	cg, e := kernelRead(r, "cgroup", 4096)
	if e != nil {
		return refuse("cgroup read")
	}
	cgroup, e := kernelCgroup(cg, id)
	if e != nil {
		return refuse("cgroup identity")
	}
	identity := kernelIdentity{PID: pid, Birth: birth, Cgroup: cgroup}
	if expected != nil && *expected != identity {
		return refuse("changed process binding")
	}
	status, e := kernelRead(r, "status", 32768)
	if e != nil {
		return refuse("status read")
	}
	if e := kernelStatus(status); e != nil {
		return kernelMeasurement{}, nil, e
	}
	for _, ns := range []string{"pid", "mnt", "net", "uts", "ipc", "cgroup"} {
		actual, e := r.Readlink("ns/" + ns)
		host, he := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || he != nil || actual == host || !strings.HasPrefix(actual, ns+":[") || !strings.HasSuffix(actual, "]") {
			return refuse("private namespace " + ns)
		}
	}
	mounts, e := kernelRead(r, "mountinfo", 131072)
	if e != nil || kernelMountsProfile(mounts, device, cgroup) != nil {
		return refuse("read-only root/bounded memory mount")
	}
	network, e := kernelRead(r, "net/dev", 32768)
	if e != nil || kernelNetwork(network) != nil {
		return refuse("loopback-only network")
	}
	cgroupRoot, e := kernelRoot("/sys/fs/cgroup"+cgroup, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return refuse("cgroup-v2 filesystem")
	}
	lifetime.cgroup = cgroupRoot
	cf, e := cgroupRoot.Open(".")
	if e != nil {
		return refuse("cgroup directory")
	}
	var cs unix.Stat_t
	e = unix.Fstat(int(cf.Fd()), &cs)
	cf.Close()
	if e != nil {
		return refuse("cgroup directory identity")
	}
	self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return refuse("observer proc root")
	}
	selfMounts, e := kernelRead(self, "mountinfo", 131072)
	self.Close()
	cgDevice := fmt.Sprintf("%d:%d", unix.Major(uint64(cs.Dev)), unix.Minor(uint64(cs.Dev)))
	if e != nil || kernelCgroupMount(selfMounts, cgDevice) != nil {
		return refuse("cgroup mount root mapping")
	}
	members, e := kernelRead(cgroupRoot, "cgroup.procs", 4096)
	if e != nil || kernelMembers(members, pid) != nil {
		return refuse("known process cgroup membership")
	}
	kind, e := kernelRead(cgroupRoot, "cgroup.type", 4096)
	if e != nil || strings.TrimSpace(string(kind)) != "domain" {
		return refuse("domain cgroup type")
	}
	for name, want := range map[string]string{"memory.max": "268435456", "pids.max": "64", "cpu.max": "100000 100000"} {
		b, e := kernelRead(cgroupRoot, name, 4096)
		if e != nil || strings.TrimSpace(string(b)) != want {
			return refuse("resource " + name)
		}
	}
	freeze, e := kernelRead(cgroupRoot, "cgroup.freeze", 4096)
	frozenValue := "0"
	if paused {
		frozenValue = "1"
	}
	if e != nil || strings.TrimSpace(string(freeze)) != frozenValue {
		return refuse("freezer request state")
	}
	events, e := kernelRead(cgroupRoot, "cgroup.events", 4096)
	if e != nil || kernelFrozen(events, paused) != nil {
		return refuse("effective frozen state")
	}
	endBirth, e := kernelBirth(r, pid)
	endGroup, ge := kernelRead(r, "cgroup", 4096)
	endDevice, ve := kernelVolumeDevice(volume)
	endMembers, me := kernelRead(cgroupRoot, "cgroup.procs", 4096)
	if e != nil || ge != nil || ve != nil || me != nil || kernelMembers(endMembers, pid) != nil || endDevice != device || endBirth != birth || !bytes.Equal(endGroup, cg) || !pidfdLive(fd) || verifyKernelIdentity(identity) != nil {
		return refuse("changed process identity")
	}
	keep = true
	return kernelMeasurement{Identity: identity, Frozen: paused, Checks: map[string]bool{"native_proc_and_cgroup2": true, "pidfd_and_birth_binding": true, "uid_caps_nnp_seccomp": true, "private_namespaces": true, "loopback_only_network": true, "readonly_root_bounded_tmpfs": true, "effective_resources": true, "effective_freezer_state": true}}, lifetime, nil
}
