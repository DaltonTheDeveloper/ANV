//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type changesPin struct {
	file   *os.File
	parent *os.File
	name   string
	stamp  nativeDirIdentity
}

// This live object cannot be constructed from journal/JSON metadata. Original
// descriptors and pidfds remain owned here until they close before cleanup.
type nativeChangesSession struct {
	online                                   *onlineInspectionPolicy
	daemonNamespaces, initNamespaces         map[string]string
	handles                                  changeHandles
	client                                   runtimeClient
	pins                                     []changesPin
	root, run, graph, volumes                *os.File
	socket, socketPIDFD                      *os.File
	socketStamp                              nativeDirIdentity
	peerPID                                  int
	peerBirth, peerExe                       string
	daemon, init                             *os.Root
	daemonPID, initPID                       int
	daemonPIDFD, initPIDFD                   *os.File
	daemonBirth, daemonExe                   string
	listener, listenerFD, engine             string
	pidFile                                  frozenFileIdentity
	cid, volume, mountpoint                  string
	transaction, image, cgroup               string
	initBirth                                string
	group                                    *os.Root
	groupFile, data, guestData, volumeParent *os.File
	groupStamp, dataStamp                    nativeDirIdentity
	hostMount, guestMount, groupMount        uint64
	hostPropagation, guestPropagation        string
	captured                                 bool
}

func nativeChangesSupported() bool {
	return os.Geteuid() == 0 && serviceNativeArchitecture()
}

func changesStamp(f *os.File) (nativeDirIdentity, error) {
	var st unix.Stat_t
	if f == nil || f.Fd() < 3 || unix.Fstat(int(f.Fd()), &st) != nil || st.Ino == 0 {
		return nativeDirIdentity{}, Err
	}
	flags, e := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	if e != nil || flags&unix.FD_CLOEXEC == 0 {
		return nativeDirIdentity{}, Err
	}
	return nativeDirIdentity{Device: uint64(st.Dev), Inode: st.Ino, Mode: st.Mode, UID: st.Uid, GID: st.Gid}, nil
}

func changesPIDLive(file *os.File) bool {
	if file == nil || file.Fd() < 3 {
		return false
	}
	flags, e := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	return e == nil && flags&unix.FD_CLOEXEC != 0 && pidfdLive(int(file.Fd())) && unix.PidfdSendSignal(int(file.Fd()), 0, nil, 0) == nil
}

func (s *nativeChangesSession) close() error { return s.handles.close() }

func (s *nativeChangesSession) pin(parent *os.File, name string) (*os.File, error) {
	var fd int
	var e error
	if parent == nil {
		if name != "/" {
			return nil, Err
		}
		fd, e = unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	} else {
		fd, e = unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	}
	if e != nil {
		return nil, Err
	}
	f := s.handles.file(fd, "anv-native-changes-prefix")
	stamp, e := changesStamp(f)
	if e != nil || !stamp.approved(false) {
		return nil, Err
	}
	s.pins = append(s.pins, changesPin{f, parent, name, stamp})
	return f, nil
}

func (s *nativeChangesSession) prefixes() error {
	if s.handles.closed || s.handles.err != nil {
		return Err
	}
	for _, p := range s.pins {
		stamp, e := changesStamp(p.file)
		if e != nil || stamp != p.stamp {
			return Err
		}
		var fd int
		if p.parent == nil {
			fd, e = unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		} else {
			fd, e = changeOpen(p.parent, p.name, true, false)
		}
		if e != nil {
			return Err
		}
		f := os.NewFile(uintptr(fd), "anv-native-prefix-current")
		actual, e := changesStamp(f)
		ce := f.Close()
		if e != nil || ce != nil || actual != p.stamp {
			return Err
		}
	}
	stamp, e := changesStamp(s.graph)
	if e != nil || stamp.UID != 0 || stamp.GID != 0 || stamp.Mode&07777 != 0700 && stamp.Mode&07777 != 0710 {
		return Err
	}
	_, e = unix.Fgetxattr(int(s.graph.Fd()), "system.posix_acl_access", nil)
	if e != unix.ENODATA {
		return Err
	}
	// Only the fixed OS /var/run alias is admitted, never an arbitrary caller
	// path. Its protected /var parent remains one of the original pins.
	target, e := os.Readlink("/var/run")
	if e != nil || target != "/run" && target != "../run" {
		return Err
	}
	return nil
}

func changesPIDFile(run *os.File) (pid int, identity frozenFileIdentity, err error) {
	var h changeHandles
	defer func() {
		if h.close() != nil {
			err = Err
		}
	}()
	fd, e := changeOpen(run, "docker.pid", false, true)
	if e != nil {
		return 0, identity, Err
	}
	f := h.file(fd, "anv-native-daemon-pid-file")
	identity, e = frozenStat(f)
	if e != nil || identity.UID != 0 || identity.Mode&0022 != 0 || identity.Size < 1 || identity.Size > 16 {
		return 0, identity, Err
	}
	fd, e = unix.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return 0, identity, Err
	}
	reader := h.file(fd, "anv-native-daemon-pid-read")
	actual, e := frozenStat(reader)
	if e != nil || actual != identity {
		return 0, identity, Err
	}
	b, e := io.ReadAll(io.LimitReader(reader, 17))
	value, pe := strconv.ParseInt(string(b), 10, 32)
	if e != nil || pe != nil || value < 1 || strconv.FormatInt(value, 10) != string(b) || int64(len(b)) != identity.Size || nativeFrozenCurrent(run, "docker.pid", f, identity) != nil {
		return 0, identity, Err
	}
	return int(value), identity, nil
}

func changesExecutable(pid int, expected string) (string, error) {
	name := fmt.Sprintf("/proc/%d/exe", pid)
	target, e := os.Readlink(name)
	if e != nil || filepath.Base(target) != expected {
		return "", Err
	}
	f, e := os.Open(name)
	if e != nil {
		return "", Err
	}
	info, e := f.Stat()
	var st unix.Stat_t
	se := unix.Fstat(int(f.Fd()), &st)
	ce := f.Close()
	if e != nil || se != nil || ce != nil || !info.Mode().IsRegular() || st.Uid != 0 || st.Mode&0022 != 0 {
		return "", Err
	}
	return fmt.Sprintf("%d:%d:%d", st.Dev, st.Ino, st.Mode), nil
}

func (s *nativeChangesSession) output(ctx context.Context, args ...string) ([]byte, error) {
	child, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	b := &boundedBuffer{limit: 131072, cancel: cancel}
	c := s.client.command(child, args...)
	c.Stdout = b
	if c.Run() != nil || b.exceeded || child.Err() != nil {
		return nil, Err
	}
	return b.Bytes(), nil
}

func (s *nativeChangesSession) daemonCurrent(ctx context.Context) error {
	if ctx.Err() != nil {
		return workRefused("reviewed workspace daemon lifetime/mapping: owner context")
	}
	if s.prefixes() != nil {
		return workRefused("reviewed workspace daemon lifetime/mapping: pinned prefixes")
	}
	if s.daemon == nil {
		return workRefused("reviewed workspace daemon lifetime/mapping: original proc handle")
	}
	if !changesPIDLive(s.daemonPIDFD) {
		return workRefused("reviewed workspace daemon lifetime/mapping: daemon process probe")
	}
	if !changesPIDLive(s.socketPIDFD) {
		return workRefused("reviewed workspace daemon lifetime/mapping: socket peer process probe")
	}
	if kernelNamespaceMapping(s.daemonPID) != nil {
		return workRefused("reviewed workspace daemon lifetime/mapping: observer namespace mapping")
	}
	heldSocket, e := changesStamp(s.socket)
	if e != nil || heldSocket != s.socketStamp {
		return workRefused("reviewed workspace retained socket custody")
	}
	for ns, original := range s.daemonNamespaces {
		current, e := s.daemon.Readlink("ns/" + ns)
		own, oe := os.Readlink("/proc/self/ns/" + ns)
		if e != nil || oe != nil || current != original || own != original {
			return workRefused("reviewed workspace original daemon namespaces")
		}
	}
	pid, identity, e := changesPIDFile(s.run)
	birth, be := kernelBirth(s.daemon, s.daemonPID)
	exe, ee := changesExecutable(s.daemonPID, "dockerd")
	if e != nil || be != nil || ee != nil || pid != s.daemonPID || identity != s.pidFile || birth != s.daemonBirth || exe != s.daemonExe {
		return workRefused("reviewed workspace daemon PID binding")
	}
	fd, e := changeOpen(s.run, "docker.sock", false, true)
	if e != nil {
		return workRefused("reviewed workspace current socket reopen")
	}
	f := os.NewFile(uintptr(fd), "anv-native-socket-current")
	stamp, e := changesStamp(f)
	ce := f.Close()
	if e != nil || ce != nil || stamp != s.socketStamp {
		return workRefused("reviewed workspace socket identity")
	}
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	conn, e := (&net.Dialer{}).DialContext(child, "unix", "/var/run/docker.sock")
	cancel()
	if e != nil {
		return workRefused("reviewed workspace local socket probe")
	}
	cred, e := unixPeerCredentials(conn)
	ce = conn.Close()
	if e != nil || ce != nil || cred.Uid != 0 || int(cred.Pid) != s.peerPID {
		return workRefused("reviewed workspace listener creator")
	}
	peer, e := kernelRoot(fmt.Sprintf("/proc/%d", s.peerPID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace current peer proc root")
	}
	peerBirth, e := kernelBirth(peer, s.peerPID)
	ce = peer.Close()
	peerName := "dockerd"
	if s.peerPID == 1 {
		peerName = "systemd"
	}
	peerExe, pe := changesExecutable(s.peerPID, peerName)
	if e != nil || ce != nil || pe != nil || peerBirth != s.peerBirth || peerExe != s.peerExe || kernelNamespaceMapping(s.peerPID) != nil {
		return workRefused("reviewed workspace current peer lifetime")
	}
	unixTable, e := kernelRead(s.daemon, "net/unix", 1<<20)
	listener, le := dockerChangesListener(unixTable)
	if e != nil || le != nil || listener != s.listener {
		return workRefused("reviewed workspace listener association")
	}
	if s.listenerFD == "" {
		directory, e := s.daemon.Open("fd")
		if e != nil {
			return workRefused("reviewed workspace original daemon FD directory")
		}
		entries, e := directory.ReadDir(8193)
		ce = directory.Close()
		if e != nil && e != io.EOF || ce != nil || len(entries) > 8192 {
			return workRefused("reviewed workspace original daemon FD enumeration")
		}
		for _, entry := range entries {
			if ctx.Err() != nil {
				return workRefused("reviewed workspace listener association context")
			}
			value, e := s.daemon.Readlink("fd/" + entry.Name())
			// Association is an existential positive, not complete FD-set
			// enumeration. A lost unrelated short-lived client FD proves
			// nothing; only this successful listener read can bind custody.
			if e == nil && value == "socket:["+s.listener+"]" {
				s.listenerFD = entry.Name()
				break
			}
		}
	}
	value, e := s.daemon.Readlink("fd/" + s.listenerFD)
	if s.listenerFD == "" || e != nil || value != "socket:["+s.listener+"]" {
		return workRefused("reviewed workspace original listener FD association")
	}
	raw, e := s.output(ctx, "info", "--format={{json .}}")
	var info struct {
		ID, DockerRootDir string
		SecurityOptions   []string
	}
	if e != nil || json.Unmarshal(raw, &info) != nil || info.ID != s.engine || info.DockerRootDir != "/var/lib/docker" {
		return workRefused("reviewed workspace current engine metadata")
	}
	for _, option := range info.SecurityOptions {
		if strings.Contains(option, "rootless") || strings.Contains(option, "userns") {
			return workRefused("reviewed workspace rootful engine policy")
		}
	}
	endBirth, e := kernelBirth(s.daemon, s.daemonPID)
	if e != nil || endBirth != s.daemonBirth || !changesPIDLive(s.daemonPIDFD) || s.prefixes() != nil {
		return workRefused("reviewed workspace final daemon lifetime")
	}
	return nil
}

func prepareNativeChanges(ctx context.Context, client runtimeClient) (_ *nativeChangesSession, err error) {
	if !nativeChangesSupported() || ctx.Err() != nil || client.backendName() != "docker" {
		return nil, workRefused("reviewed changes require native rootful Linux operator")
	}
	// Reserve the standard slots before retaining any host descriptor. A
	// missing stdin/stdout/stderr must not be reused and later remapped to
	// Docker's explicit stdio through os.Stdin/os.Stdout aliases.
	for _, fd := range []uintptr{0, 1, 2} {
		if _, e := unix.FcntlInt(fd, unix.F_GETFD, 0); e != nil {
			return nil, workRefused("reviewed workspace requires open standard descriptors")
		}
	}
	s := &nativeChangesSession{client: client}
	keep := false
	defer func() {
		if !keep {
			s.close()
		}
	}()
	proc, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return nil, workRefused("reviewed workspace native proc root")
	}
	_, e = kernelBirth(proc, os.Getpid())
	ce := proc.Close()
	release, re := readKernel("/proc/sys/kernel/osrelease", 4096)
	if e != nil || ce != nil || re != nil || bytes.Contains(bytes.ToLower(release), []byte("microsoft")) || bytes.Contains(bytes.ToLower(release), []byte("wsl")) {
		return nil, workRefused("reviewed workspace native proc/kernel prerequisite")
	}
	s.root, e = s.pin(nil, "/")
	if e != nil {
		return nil, workRefused("reviewed workspace protected filesystem root")
	}
	varDir, e := s.pin(s.root, "var")
	if e != nil {
		return nil, workRefused("reviewed workspace protected var parent")
	}
	lib, e := s.pin(varDir, "lib")
	if e != nil {
		return nil, workRefused("reviewed workspace protected lib parent")
	}
	s.graph, e = s.pin(lib, "docker")
	if e != nil {
		return nil, workRefused("reviewed workspace protected Docker root")
	}
	s.volumes, e = s.pin(s.graph, "volumes")
	if e != nil {
		return nil, workRefused("reviewed workspace protected volume parent")
	}
	s.run, e = s.pin(s.root, "run")
	if e != nil || s.prefixes() != nil {
		return nil, workRefused("reviewed workspace protected default Docker layout")
	}
	s.daemonPID, s.pidFile, e = changesPIDFile(s.run)
	if e != nil {
		return nil, workRefused("reviewed workspace protected daemon PID file")
	}
	s.daemon, e = kernelRoot(fmt.Sprintf("/proc/%d", s.daemonPID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return nil, workRefused("reviewed workspace original daemon proc root")
	}
	s.handles.roots = append(s.handles.roots, s.daemon)
	s.daemonBirth, e = kernelBirth(s.daemon, s.daemonPID)
	if e != nil {
		return nil, workRefused("reviewed workspace original daemon birth")
	}
	s.daemonExe, e = changesExecutable(s.daemonPID, "dockerd")
	if e != nil {
		return nil, workRefused("reviewed workspace original daemon executable")
	}
	s.daemonNamespaces = map[string]string{}
	for _, ns := range []string{"pid", "mnt", "net", "user", "cgroup"} {
		value, e := s.daemon.Readlink("ns/" + ns)
		if e != nil || value == "" {
			return nil, workRefused("reviewed workspace original daemon namespaces")
		}
		s.daemonNamespaces[ns] = value
	}
	fd, e := unix.PidfdOpen(s.daemonPID, 0)
	if e != nil {
		return nil, workRefused("reviewed workspace original daemon pidfd")
	}
	s.daemonPIDFD = s.handles.file(fd, "anv-original-dockerd-pidfd")
	fd, e = changeOpen(s.run, "docker.sock", false, true)
	if e != nil {
		return nil, workRefused("reviewed workspace original socket open")
	}
	s.socket = s.handles.file(fd, "anv-original-docker-socket")
	s.socketStamp, e = changesStamp(s.socket)
	if e != nil || s.socketStamp.Mode&unix.S_IFMT != unix.S_IFSOCK || s.socketStamp.UID != 0 ||
		(s.socketStamp.Mode&07777 != 0600 && s.socketStamp.Mode&07777 != 0660) {
		return nil, workRefused("reviewed workspace original socket metadata")
	}
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	conn, e := (&net.Dialer{}).DialContext(child, "unix", "/var/run/docker.sock")
	cancel()
	if e != nil {
		return nil, workRefused("reviewed workspace original socket connection")
	}
	cred, e := unixPeerCredentials(conn)
	ce = conn.Close()
	if e != nil || ce != nil || cred.Uid != 0 || int(cred.Pid) != s.daemonPID && cred.Pid != 1 {
		return nil, workRefused("reviewed workspace original socket peer")
	}
	s.peerPID = int(cred.Pid)
	peer, e := kernelRoot(fmt.Sprintf("/proc/%d", s.peerPID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return nil, workRefused("reviewed workspace original peer proc root")
	}
	s.peerBirth, e = kernelBirth(peer, s.peerPID)
	ce = peer.Close()
	name := "dockerd"
	if s.peerPID == 1 {
		name = "systemd"
	}
	s.peerExe, re = changesExecutable(s.peerPID, name)
	if e != nil || ce != nil || re != nil {
		return nil, workRefused("reviewed workspace original peer lifetime")
	}
	fd, e = unix.PidfdOpen(s.peerPID, 0)
	if e != nil {
		return nil, workRefused("reviewed workspace original peer pidfd")
	}
	s.socketPIDFD = s.handles.file(fd, "anv-original-socket-creator-pidfd")
	table, e := kernelRead(s.daemon, "net/unix", 1<<20)
	s.listener, re = dockerChangesListener(table)
	if e != nil || re != nil {
		return nil, workRefused("reviewed workspace original listener table")
	}
	raw, e := s.output(ctx, "info", "--format={{json .}}")
	var info struct{ ID, DockerRootDir string }
	if e != nil || json.Unmarshal(raw, &info) != nil || info.DockerRootDir != "/var/lib/docker" || len(info.ID) < 16 || len(info.ID) > 128 {
		return nil, workRefused("reviewed workspace original engine metadata")
	}
	s.engine = info.ID
	if e = s.daemonCurrent(ctx); e != nil {
		return nil, e
	}
	keep = true
	return s, nil
}

func (s *nativeChangesSession) capture(ctx context.Context, cid, volume, mountpoint, transaction, image string) error {
	if s.captured {
		return workRefused("reviewed workspace initial daemon state")
	}
	if e := s.daemonCurrent(ctx); e != nil {
		return fmt.Errorf("%w: reviewed workspace initial daemon state", e)
	}
	raw, e := s.output(ctx, "inspect", cid)
	pid, pe := dockerChangesPIDPolicy(raw, cid, transaction, image, volume, mountpoint, true, s.online)
	if e != nil || pe != nil {
		return workRefused("reviewed workspace initial native container state")
	}
	s.cid, s.volume, s.mountpoint, s.transaction, s.image, s.initPID = cid, volume, mountpoint, transaction, image, pid
	parent, e := s.pin(s.volumes, volume)
	if e != nil {
		return workRefused("reviewed workspace original volume parent")
	}
	s.volumeParent = parent
	fd, e := changeOpen(parent, "_data", true, false)
	if e != nil {
		return workRefused("reviewed workspace original tmpfs handle")
	}
	s.data = s.handles.file(fd, "anv-original-workspace-tmpfs")
	device, e := kernelVolumeDevice(s.data)
	if e != nil {
		return workRefused("reviewed workspace original bounded tmpfs")
	}
	s.dataStamp, e = changesStamp(s.data)
	if e != nil {
		return workRefused("reviewed workspace original tmpfs metadata")
	}
	s.hostMount, e = retirementFSMount(s.data, unix.TMPFS_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original host mount ID")
	}
	self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original host proc root")
	}
	initialMount, e := dockerChangesMountMustRead(self, "mountinfo", mountpoint, device, false)
	ce := self.Close()
	if e != nil || ce != nil || initialMount.ID != s.hostMount {
		return workRefused("reviewed workspace original host mountinfo")
	}
	s.hostPropagation = initialMount.Propagation
	s.init, e = kernelRoot(fmt.Sprintf("/proc/%d", pid), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original init proc root")
	}
	s.handles.roots = append(s.handles.roots, s.init)
	s.initBirth, e = kernelBirth(s.init, pid)
	if e != nil {
		return workRefused("reviewed workspace original init birth")
	}
	s.initNamespaces = map[string]string{}
	for _, ns := range []string{"pid", "mnt", "net", "uts", "ipc", "cgroup", "user"} {
		value, e := s.init.Readlink("ns/" + ns)
		if e != nil || value == "" {
			return workRefused("reviewed workspace original init namespaces")
		}
		s.initNamespaces[ns] = value
	}
	fd, e = unix.PidfdOpen(pid, 0)
	if e != nil {
		return workRefused("reviewed workspace original init pidfd")
	}
	s.initPIDFD = s.handles.file(fd, "anv-original-workspace-init-pidfd")
	cg, e := kernelRead(s.init, "cgroup", 4096)
	s.cgroup, pe = dockerChangesCgroup(cg, cid)
	if e != nil || pe != nil {
		return workRefused("reviewed workspace original init cgroup layout")
	}
	s.group, e = kernelRoot("/sys/fs/cgroup"+s.cgroup, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original cgroup root")
	}
	s.handles.roots = append(s.handles.roots, s.group)
	s.groupFile, e = s.group.Open(".")
	if e != nil {
		return workRefused("reviewed workspace original cgroup descriptor")
	}
	s.handles.files = append(s.handles.files, s.groupFile)
	s.groupStamp, e = changesStamp(s.groupFile)
	if e != nil || !s.groupStamp.approved(false) {
		return workRefused("reviewed workspace original cgroup metadata")
	}
	s.groupMount, e = retirementFSMount(s.groupFile, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original cgroup mount")
	}
	guest, e := s.openGuestWork()
	if e != nil {
		return workRefused("reviewed workspace original guest work")
	}
	s.guestData = guest
	s.handles.files = append(s.handles.files, guest)
	s.guestMount, e = retirementFSMount(guest, unix.TMPFS_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original guest mount")
	}
	guestMount, e := dockerChangesMountMustRead(s.init, "mountinfo", "/work", device, true)
	if e != nil {
		return fmt.Errorf("%w: original guest mountinfo", e)
	}
	if e = dockerChangesPropagation(s.hostPropagation, guestMount.Propagation); e != nil {
		return e
	}
	s.guestPropagation = guestMount.Propagation
	s.captured = true
	return s.current(ctx, true)
}

func (s *nativeChangesSession) openGuestWork() (*os.File, error) {
	fd, e := unix.Open(fmt.Sprintf("/proc/%d/root", s.initPID), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, Err
	}
	root := os.NewFile(uintptr(fd), "anv-verified-init-root")
	workFD, e := changeOpen(root, "work", true, false) // one expected work mount
	ce := root.Close()
	if e != nil || ce != nil {
		if e == nil {
			unix.Close(workFD)
		}
		return nil, Err
	}
	return os.NewFile(uintptr(workFD), "anv-verified-init-work"), nil
}

func dockerChangesMountMustRead(root *os.Root, name, destination, device string, guest bool) (changesMount, error) {
	b, e := kernelRead(root, name, 1<<20)
	if e != nil {
		return changesMount{}, workRefused("reviewed workspace mountinfo read")
	}
	return dockerChangesMount(b, destination, device, guest)
}

func (s *nativeChangesSession) current(ctx context.Context, paused bool) error {
	if !s.captured {
		return workRefused("reviewed workspace original custody")
	}
	if e := s.daemonCurrent(ctx); e != nil {
		return fmt.Errorf("%w: current daemon custody", e)
	}
	if s.handles.closed || !changesPIDLive(s.initPIDFD) {
		return workRefused("reviewed workspace original custody")
	}
	raw, e := s.output(ctx, "inspect", s.cid)
	pid, pe := dockerChangesPIDPolicy(raw, s.cid, s.transaction, s.image, s.volume, s.mountpoint, paused, s.online)
	birth, be := kernelBirth(s.init, s.initPID)
	cg, ce := kernelRead(s.init, "cgroup", 4096)
	if e != nil || pe != nil || be != nil || ce != nil || pid != s.initPID || birth != s.initBirth || string(cg) != "0::"+s.cgroup+"\n" {
		return workRefused("reviewed workspace original init/cgroup")
	}
	if mount, e := s.client.volume(ctx, s.volume, s.transaction); e != nil || mount != s.mountpoint {
		return workRefused("reviewed workspace current named volume")
	}
	for _, ns := range []string{"pid", "mnt", "net", "uts", "ipc", "cgroup", "user"} {
		own, e := os.Readlink("/proc/self/ns/" + ns)
		guest, ge := s.init.Readlink("ns/" + ns)
		private := ns != "user"
		if e != nil || ge != nil || (guest != own) != private || guest != s.initNamespaces[ns] || !strings.HasPrefix(guest, ns+":[") || !strings.HasSuffix(guest, "]") {
			return workRefused("reviewed workspace original namespace continuity")
		}
	}
	status, e := kernelRead(s.init, "status", 32768)
	if e != nil || kernelStatus(status) != nil {
		return workRefused("reviewed workspace native UID/caps/seccomp")
	}
	for name, expected := range map[string]string{"memory.max": "268435456", "pids.max": "64", "cpu.max": "100000 100000", "cgroup.type": "domain"} {
		b, e := kernelRead(s.group, name, 4096)
		if e != nil || strings.TrimSpace(string(b)) != expected {
			return workRefused("reviewed workspace effective fixed quota" + " " + name)
		}
	}
	freeze := "0"
	if paused {
		freeze = "1"
	}
	b, e := kernelRead(s.group, "cgroup.freeze", 4096)
	events, ee := kernelRead(s.group, "cgroup.events", 4096)
	members, me := kernelRead(s.group, "cgroup.procs", 4096)
	if e != nil || ee != nil || me != nil || strings.TrimSpace(string(b)) != freeze || kernelFrozen(events, paused) != nil || kernelMembers(members, s.initPID) != nil {
		return workRefused("reviewed workspace effective whole-cgroup freeze")
	}
	stamp, e := changesStamp(s.groupFile)
	if e != nil || stamp != s.groupStamp {
		return workRefused("reviewed workspace retained cgroup identity")
	}
	group, e := kernelRoot("/sys/fs/cgroup"+s.cgroup, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return workRefused("reviewed workspace original cgroup path")
	}
	f, e := group.Open(".")
	if e != nil {
		group.Close()
		return workRefused("reviewed workspace original cgroup descriptor")
	}
	currentStamp, e := changesStamp(f)
	currentGroupMount, mountErr := retirementFSMount(f, unix.CGROUP2_SUPER_MAGIC)
	fe, ge := f.Close(), group.Close()
	if e != nil || mountErr != nil || fe != nil || ge != nil || currentStamp != s.groupStamp || currentGroupMount != s.groupMount {
		return workRefused("reviewed workspace original cgroup mount identity")
	}
	fd, e := changeOpen(s.volumeParent, "_data", true, false)
	if e != nil {
		return workRefused("reviewed workspace workspace root reopen")
	}
	f = os.NewFile(uintptr(fd), "anv-current-workspace-root")
	currentStamp, e = changesStamp(f)
	mountID, ve := retirementFSMount(f, unix.TMPFS_MAGIC)
	fe = f.Close()
	device, de := kernelVolumeDevice(s.data)
	dataStamp, se := changesStamp(s.data)
	if e != nil || ve != nil || fe != nil || de != nil || se != nil || currentStamp != s.dataStamp || dataStamp != s.dataStamp || mountID != s.hostMount {
		return workRefused("reviewed workspace original memory mount")
	}
	guest, e := s.openGuestWork()
	if e != nil {
		return workRefused("reviewed workspace original guest root reopen")
	}
	guestStamp, e := changesStamp(guest)
	guestMount, ve := retirementFSMount(guest, unix.TMPFS_MAGIC)
	fe = guest.Close()
	heldGuestStamp, se := changesStamp(s.guestData)
	if e != nil || ve != nil || fe != nil || se != nil || guestStamp != s.dataStamp || heldGuestStamp != s.dataStamp || guestMount != s.guestMount {
		return workRefused("reviewed workspace init mount correspondence")
	}
	workMount, e := dockerChangesMountMustRead(s.init, "mountinfo", "/work", device, true)
	if e != nil {
		return fmt.Errorf("%w: current guest mountinfo", e)
	}
	self, se := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if se != nil {
		if self != nil {
			self.Close()
		}
		return workRefused("reviewed workspace observer mountinfo root")
	}
	hostMount, e := dockerChangesMountMustRead(self, "mountinfo", s.mountpoint, device, false)
	selfMounts, me := kernelRead(self, "mountinfo", 1<<20)
	fe = self.Close()
	if e != nil {
		return fmt.Errorf("%w: current host mountinfo", e)
	}
	if workMount.Propagation != s.guestPropagation || dockerChangesPropagation(hostMount.Propagation, workMount.Propagation) != nil {
		return workRefused("reviewed workspace original propagation continuity")
	}
	if e != nil || me != nil || fe != nil || hostMount.ID != s.hostMount || hostMount.Propagation != s.hostPropagation || workMount.ID != s.guestMount ||
		kernelCgroupMount(selfMounts, fmt.Sprintf("%d:%d", unix.Major(s.groupStamp.Device), unix.Minor(s.groupStamp.Device))) != nil {
		return workRefused("reviewed workspace namespace-local mount identity")
	}
	if ctx.Err() != nil || !changesPIDLive(s.initPIDFD) {
		return workRefused("reviewed workspace final current context/lifetime")
	}
	if e := s.daemonCurrent(ctx); e != nil {
		return fmt.Errorf("%w: final current daemon custody", e)
	}
	return nil
}

func (s *nativeChangesSession) collect(ctx context.Context, candidates []string) (map[string][]byte, error) {
	if e := s.current(ctx, true); e != nil {
		return nil, fmt.Errorf("%w: reviewed workspace frozen capture custody", e)
	}
	files := make(map[string][]byte, len(candidates))
	total := 0
	for _, p := range candidates {
		data, present, e := readChangeCandidate(ctx, s.data, p)
		if e != nil {
			return nil, workRefused("reviewed workspace candidate read")
		}
		if present {
			total += len(data)
			if total > 16*workFileLimit {
				return nil, Err
			}
			files[p] = data
		}
	}
	if s.current(ctx, true) != nil {
		return nil, workRefused("reviewed workspace frozen capture completion")
	}
	return files, nil
}
