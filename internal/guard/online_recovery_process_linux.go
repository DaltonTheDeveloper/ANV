//go:build linux

package guard

import (
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const onlinePIDFSPollReadNormal = 0x40 // Linux UAPI POLLRDNORM, emitted by pidfd_poll.

// These are necessary compatibility prerequisites for the closed profile,
// not proof of kernel provenance or nonreuse semantics. The profile requires
// a trusted kernel retaining Linux v6.14's full64, per-boot PIDFS incarnation
// allocation and whole-thread-group pidfd_poll semantics. A release string,
// feature probe or successful roundtrip cannot qualify an arbitrary vendor
// kernel. Native observations, source trust and future recovery authority
// remain separate predicates; older/backported kernels are refused here.
func onlineProcessKernelPrerequisites() bool {
	var u unix.Utsname
	if !nativeChangesSupported() || unix.Uname(&u) != nil {
		return false
	}
	parts := strings.SplitN(unix.ByteSliceToString(u.Release[:]), ".", 3)
	if len(parts) != 3 {
		return false
	}
	major, me := strconv.ParseUint(parts[0], 10, 32)
	minor, ne := strconv.ParseUint(parts[1], 10, 32)
	return me == nil && ne == nil && (major > 6 || major == 6 && minor >= 14)
}

// This fresh witness is deliberately distinct from nativeChangesSession and
// kernelSession. It has only metadata, checked closure and whole-thread-group
// retirement observations. It cannot read a workspace or recover Work results.
type onlineProcessWitness struct {
	mu       sync.Mutex
	file     *os.File
	claim    onlineProcessClaim
	closed   bool
	closeErr error
}

func duplicateOnlineProcessFile(borrowed *os.File) (*os.File, error) {
	if borrowed == nil {
		return nil, onlineProcessRefused("descriptor")
	}
	raw, e := borrowed.SyscallConn()
	if e != nil {
		return nil, onlineProcessRefused("descriptor")
	}
	fd := -1
	var duplicateErr error
	e = raw.Control(func(held uintptr) { fd, duplicateErr = unix.FcntlInt(held, unix.F_DUPFD_CLOEXEC, 3) })
	if e != nil || duplicateErr != nil || fd < 3 {
		if fd >= 0 {
			unix.Close(fd)
		}
		return nil, onlineProcessRefused("descriptor")
	}
	file := os.NewFile(uintptr(fd), "anv-online-cleanup-process-witness")
	if file == nil {
		unix.Close(fd)
		return nil, onlineProcessRefused("descriptor")
	}
	return file, nil
}

// The caller exclusively owns this file through its operation. Avoid File.Fd:
// it may clear NONBLOCK on a dup's shared open description as a Go side effect.
func onlineProcessFD(file *os.File) (int, error) {
	if file == nil {
		return -1, onlineProcessRefused("descriptor")
	}
	raw, e := file.SyscallConn()
	if e != nil {
		return -1, onlineProcessRefused("descriptor")
	}
	fd := -1
	if raw.Control(func(held uintptr) { fd = int(held) }) != nil || fd < 3 {
		return -1, onlineProcessRefused("descriptor")
	}
	return fd, nil
}

func sampleOnlineProcessClaim(file *os.File, tgid int) (onlineProcessClaim, error) {
	var c onlineProcessClaim
	if !nativeChangesSupported() || file == nil {
		return c, onlineProcessRefused("platform")
	}
	if !onlineProcessKernelPrerequisites() {
		return c, onlineProcessRefused("kernel-profile")
	}
	boot, e := nativeJournalEpoch()
	if e != nil {
		return c, onlineProcessRefused("epoch")
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	var sx unix.Statx_t
	fd, e := onlineProcessFD(file)
	if e != nil {
		return c, e
	}
	flags, fe := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	dflags, de := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if fe != nil || de != nil || dflags != unix.FD_CLOEXEC || flags & ^(unix.O_RDWR|unix.O_NONBLOCK) != 0 || flags&unix.O_ACCMODE != unix.O_RDWR {
		return c, onlineProcessRefused("descriptor-flags")
	}
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.PID_FS_MAGIC {
		return c, onlineProcessRefused("pidfs-type")
	}
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID_UNIQUE|unix.STATX_INO, &sx) != nil ||
		sx.Mask&unix.STATX_MNT_ID_UNIQUE == 0 || sx.Mask&unix.STATX_INO == 0 || sx.Ino != st.Ino || sx.Mnt_id == 0 {
		return c, onlineProcessRefused("unique-mount")
	}
	// PIDFS intentionally masks S_IFMT. Its full 64-bit inode is a typed kernel
	// process incarnation, not an ordinary reusable filesystem inode. This mode
	// does not try export/open-by-handle, including as an opportunistic fallback.
	self, e := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return c, onlineProcessRefused("namespace")
	}
	// Self-only procfs facts bind the numeric lookup namespace. No target
	// /proc path or target metadata is consulted to decide incarnation identity.
	namespace, namespaceErr := self.Readlink("ns/pid")
	_, mappingErr := kernelBirth(self, os.Getpid())
	closeErr := self.Close()
	if namespaceErr != nil || mappingErr != nil || closeErr != nil {
		return c, onlineProcessRefused("namespace")
	}
	c = onlineProcessClaim{onlineProcessClaimKind, onlineProcessKernelProfile, boot, namespace, sx.Mnt_id, uint64(st.Dev), st.Ino, tgid}
	end, e := nativeJournalEpoch()
	if e != nil || end != boot || !c.valid() {
		return onlineProcessClaim{}, onlineProcessRefused("claim")
	}
	return c, nil
}

func sameOnlineProcessClaim(a, b onlineProcessClaim) bool {
	return a == b
}

// Only the original recorded TGID is looked up, read-only, with flags0. Before
// any other process metadata or operation, its actual PIDFS incarnation and
// original boot/namespace/unique mount must match. Missing or reused TGIDs
// remain refusals here; they confer no retirement, action or operation ACK.
// A future cleanup-authority constructor must independently pin the original
// daemon/namespace coupling before interpreting such observations.
func openOnlineProcessWitness(claim onlineProcessClaim) (w *onlineProcessWitness, err error) {
	if !nativeChangesSupported() || !claim.valid() {
		return nil, onlineProcessRefused("claim")
	}
	fd, e := unix.PidfdOpen(claim.TGID, 0)
	if e != nil {
		if e == unix.ESRCH {
			return nil, onlineProcessRefused("process-missing")
		}
		return nil, onlineProcessRefused("process-open")
	}
	file := os.NewFile(uintptr(fd), "anv-reopened-original-online-process")
	if file == nil {
		unix.Close(fd)
		return nil, onlineProcessRefused("descriptor")
	}
	actual, e := sampleOnlineProcessClaim(file, claim.TGID)
	if e != nil || !sameOnlineProcessClaim(actual, claim) {
		if file.Close() != nil {
			return nil, onlineProcessRefused("descriptor-close")
		}
		if e != nil {
			return nil, e
		}
		return nil, onlineProcessRefused("process-incarnation")
	}
	return &onlineProcessWitness{file: file, claim: claim}, nil
}

// Capture is descriptive, not cleanup authorization. Its only callers must be
// inside the original live-custody permit mint or exact created-actor ACK. The
// required actual PIDFS lookup roundtrip precedes durable publication/intake.
func captureOnlineProcessClaim(original *os.File, tgid int) (claim onlineProcessClaim, err error) {
	file, e := duplicateOnlineProcessFile(original)
	if e != nil {
		return claim, e
	}
	defer func() {
		if file.Close() != nil {
			claim, err = onlineProcessClaim{}, onlineProcessRefused("descriptor-close")
		}
	}()
	claim, e = sampleOnlineProcessClaim(file, tgid)
	if e != nil {
		return onlineProcessClaim{}, e
	}
	witness, e := openOnlineProcessWitness(claim)
	if e != nil {
		return onlineProcessClaim{}, e
	}
	retired, observed := witness.retired()
	if witness.close() != nil {
		return onlineProcessClaim{}, onlineProcessRefused("descriptor-close")
	}
	if observed != nil || retired {
		return onlineProcessClaim{}, onlineProcessRefused("not-live")
	}
	return claim, nil
}

// This observes the original whole thread group; it never calls waitid/Wait,
// claims reaping/exit status, signals a numeric PID or treats ECHILD as a join.
func (w *onlineProcessWitness) retired() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return false, onlineProcessRefused("witness-closed")
	}
	actual, e := sampleOnlineProcessClaim(w.file, w.claim.TGID)
	if e != nil || !sameOnlineProcessClaim(actual, w.claim) {
		return false, onlineProcessRefused("process-incarnation")
	}
	fd, e := onlineProcessFD(w.file)
	if e != nil {
		return false, e
	}
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, e := unix.Poll(p, 0)
	if e != nil {
		return false, onlineProcessRefused("retirement-poll")
	}
	if n == 0 && p[0].Revents == 0 {
		return false, nil
	}
	allowed := int16(unix.POLLIN | onlinePIDFSPollReadNormal | unix.POLLHUP)
	if n != 1 || p[0].Revents&unix.POLLIN == 0 || p[0].Revents & ^allowed != 0 {
		return false, onlineProcessRefused("retirement-poll")
	}
	return true, nil
}

func (w *onlineProcessWitness) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		w.closed = true
		if w.file == nil || w.file.Close() != nil {
			w.closeErr = onlineProcessRefused("descriptor-close")
		}
		w.file = nil
	}
	return w.closeErr
}
