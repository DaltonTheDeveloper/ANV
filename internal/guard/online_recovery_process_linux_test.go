//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This is a trusted, source-free fixture, never code returned by a guest. The
// leader waits for an explicit control byte before pthread_exit; the worker
// remains alive until a different, private pipe authorizes group termination.
const onlineProcessPthreadFixture = `#include <pthread.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdlib.h>
static void *worker(void *unused) {
    const char ready[] = "leader-ready\n";
    char command;
    (void)unused;
    if (write(3, ready, sizeof(ready)-1) != sizeof(ready)-1) _exit(3);
    if (read(0, &command, 1) != 1 || command != 'x') _exit(4);
    _exit(0);
}
static void *probe(void *unused) {
    char identity[12], command;
    (void)unused;
    int n = snprintf(identity, sizeof(identity), "%010ld\n", (long)syscall(SYS_gettid));
    if (n != 11 || write(6, identity, 11) != 11) _exit(7);
    if (read(5, &command, 1) != 1 || command != 'p') _exit(8);
    return 0;
}
int main(void) {
    pthread_t thread, probeThread;
    char command;
    if (pthread_create(&probeThread, 0, probe, 0) != 0 || pthread_join(probeThread, 0) != 0) return 9;
    if (pthread_create(&thread, 0, worker, 0) != 0) return 2;
    if (read(4, &command, 1) != 1 || command != 'l') return 5;
    pthread_exit(0);
    return 6;
}
`

func onlineWitnessRead(ctx context.Context, f *os.File, size int) ([]byte, error) {
	if size < 1 || size > 64 {
		return nil, Err
	}
	raw, e := f.SyscallConn()
	if e != nil {
		return nil, e
	}
	fd := -1
	var flagsErr error
	if raw.Control(func(value uintptr) { fd = int(value); flagsErr = unix.SetNonblock(fd, true) }) != nil || flagsErr != nil || fd < 3 {
		return nil, Err
	}
	got := make([]byte, size)
	for at := 0; at < len(got); {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, e := unix.Poll(p, 25); e != nil && e != unix.EINTR {
			return nil, e
		}
		if p[0].Revents&unix.POLLIN == 0 {
			if p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return nil, Err
			}
			continue
		}
		n, e := unix.Read(fd, got[at:])
		if e == unix.EINTR || e == unix.EAGAIN {
			continue
		}
		if e != nil || n <= 0 {
			return nil, Err
		}
		at += n
	}
	return got, nil
}

func onlineWitnessStage(ctx context.Context, f *os.File, want string) error {
	got, e := onlineWitnessRead(ctx, f, len(want))
	if e != nil || string(got) != want {
		return Err
	}
	return nil
}

func TestOnlineCleanupProcessNativeNonparentRoundTripAndRetirement(t *testing.T) {
	if os.Getenv("ANV_REQUIRE_ONLINE_RECOVERY_NATIVE") != "1" {
		t.Skip("explicit native root PIDFS recovery qualification only")
	}
	if !nativeChangesSupported() {
		t.Fatal("native root process witness prerequisite unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	compiler, e := openOnlineTool("/usr/bin/cc")
	if e != nil {
		t.Fatal("trusted native pthread compiler prerequisite")
	}
	defer compiler.file.Close()
	null, e := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if e != nil {
		t.Fatal("private fixture output sink")
	}
	defer null.Close()
	program := filepath.Join(t.TempDir(), "trusted-pthread-target")
	build := exec.CommandContext(ctx, compiler.name, "-x", "c", "-pthread", "-O2", "-o", program, "-")
	build.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "LC_ALL=C"}
	build.Stdin, build.Stdout, build.Stderr = strings.NewReader(onlineProcessPthreadFixture), null, null
	if !compiler.current() || build.Run() != nil || !compiler.current() || ctx.Err() != nil {
		t.Fatal("trusted fixed pthread fixture compilation")
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal("owned target input pipe")
	}
	defer r.Close()
	defer w.Close()
	leaderRead, leaderWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned leader control pipe")
	}
	defer leaderRead.Close()
	defer leaderWrite.Close()
	readyRead, readyWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned target readiness pipe")
	}
	defer readyRead.Close()
	defer readyWrite.Close()
	probeRead, probeWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned nonleader release pipe")
	}
	defer probeRead.Close()
	defer probeWrite.Close()
	probeReadyRead, probeReadyWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned nonleader readiness pipe")
	}
	defer probeReadyRead.Close()
	defer probeReadyWrite.Close()
	pidfd := -1
	child := exec.CommandContext(ctx, program)
	child.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "LC_ALL=C"}
	child.Stdin, child.Stdout, child.Stderr = r, null, null
	child.ExtraFiles = []*os.File{readyWrite, leaderRead, probeRead, probeReadyWrite}
	child.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
	if child.Start() != nil {
		t.Fatal("owned atomic target process creation")
	}
	targetWaited := false
	defer func() {
		if !targetWaited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	if pidfd < 3 {
		t.Fatal("owned atomic process descriptor unavailable")
	}
	target := os.NewFile(uintptr(pidfd), "owned-native-recovery-target-pidfd")
	defer func() {
		if target.Close() != nil {
			t.Error("owned target process witness close")
		}
	}()
	claim, e := captureOnlineProcessClaim(target, child.Process.Pid)
	if e != nil {
		t.Fatal("required PIDFS incarnation/unique-mount capability unavailable", e)
	}
	if readyWrite.Close() != nil || leaderRead.Close() != nil || probeRead.Close() != nil || probeReadyWrite.Close() != nil {
		t.Fatal("owned target parent pipe closure")
	}
	identity, e := onlineWitnessRead(ctx, probeReadyRead, 11)
	if e != nil {
		t.Fatal("owned nonleader thread readiness")
	}
	probeTID, e := strconv.ParseInt(string(identity[:10]), 10, 32)
	if e != nil || probeTID <= 0 || int(probeTID) == child.Process.Pid || string(identity) != fmt.Sprintf("%010d\n", probeTID) {
		t.Fatal("canonical owned nonleader identity frame")
	}
	member, e := kernelRoot(fmt.Sprintf("/proc/%d/task/%d", child.Process.Pid, probeTID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		t.Fatal("original created target nonleader membership")
	}
	status, se := kernelRead(member, "status", 32768)
	if member.Close() != nil || se != nil || bytes.Count(status, []byte(fmt.Sprintf("\nTgid:\t%d\n", child.Process.Pid))) != 1 || bytes.Count(status, []byte(fmt.Sprintf("\nPid:\t%d\n", probeTID))) != 1 {
		t.Fatal("nonleader TID did not bind to original created TGID")
	}
	probeFD, e := unix.PidfdOpen(int(probeTID), unix.O_EXCL) // Linux PIDFD_THREAD.
	if e != nil {
		t.Fatal("owned nonleader thread descriptor")
	}
	probe := os.NewFile(uintptr(probeFD), "owned-nonleader-thread-control")
	defer func() {
		if probe.Close() != nil {
			t.Error("owned nonleader thread descriptor closure")
		}
	}()
	if _, e := captureOnlineProcessClaim(probe, int(probeTID)); !errors.Is(e, Err) || e.Error() != onlineProcessRefused("descriptor-flags").Error() {
		t.Fatal("nonleader thread descriptor accepted as process")
	}
	probePoll := []unix.PollFd{{Fd: int32(probeFD), Events: unix.POLLIN}}
	if n, e := unix.Poll(probePoll, 0); e != nil || n != 0 || probePoll[0].Revents != 0 {
		t.Fatal("owned nonleader exited before its private release")
	}
	if _, e := probeWrite.Write([]byte{'p'}); e != nil || probeWrite.Close() != nil {
		t.Fatal("exact owned nonleader exit control")
	}
	for {
		if ctx.Err() != nil {
			t.Fatal("owned nonleader thread retirement deadline")
		}
		probePoll[0].Revents = 0
		n, e := unix.Poll(probePoll, 25)
		if e == unix.EINTR {
			continue
		}
		allowed := int16(unix.POLLIN | onlinePIDFSPollReadNormal | unix.POLLHUP)
		if e != nil || n < 0 || n > 1 || probePoll[0].Revents & ^allowed != 0 {
			t.Fatal("owned nonleader thread retirement observation")
		}
		if n == 1 {
			if probePoll[0].Revents&unix.POLLIN == 0 {
				t.Fatal("owned nonleader thread retirement missing readiness")
			}
			break
		}
	}
	if onlineWitnessStage(ctx, readyRead, "leader-ready\n") != nil {
		t.Fatal("trusted target worker readiness")
	}
	// A thread pidfd must never be admitted as a whole-process witness, even
	// when it names the same leader and has the same native PIDFS inode.
	threadFD, e := unix.PidfdOpen(child.Process.Pid, unix.O_EXCL) // Linux PIDFD_THREAD.
	if e != nil {
		t.Fatal("native thread descriptor negative-control prerequisite")
	}
	thread := os.NewFile(uintptr(threadFD), "owned-leader-thread-negative-control")
	defer thread.Close()
	if _, e := captureOnlineProcessClaim(thread, child.Process.Pid); !errors.Is(e, Err) || e.Error() != onlineProcessRefused("descriptor-flags").Error() {
		t.Fatal("thread descriptor accepted as original process")
	}
	for _, mutate := range []func(*onlineProcessClaim){
		func(c *onlineProcessClaim) {
			c.Boot = strings.Repeat("a", 64)
			if c.Boot == claim.Boot {
				c.Boot = strings.Repeat("b", 64)
			}
		},
		func(c *onlineProcessClaim) {
			c.Namespace = "pid:[1]"
			if c.Namespace == claim.Namespace {
				c.Namespace = "pid:[2]"
			}
		},
		func(c *onlineProcessClaim) {
			c.Mount ^= 1
			if c.Mount == 0 {
				c.Mount = 2
			}
		},
		func(c *onlineProcessClaim) {
			c.Device ^= 1
			if c.Device == 0 {
				c.Device = 2
			}
		},
		func(c *onlineProcessClaim) { c.Inode += 2 },
		func(c *onlineProcessClaim) { c.TGID = os.Getpid() },
	} {
		wrong := claim
		mutate(&wrong)
		witness, e := openOnlineProcessWitness(wrong)
		if witness != nil {
			_ = witness.close()
			t.Fatal("mismatched original identity adopted")
		}
		if !errors.Is(e, Err) || e.Error() != onlineProcessRefused("process-incarnation").Error() {
			t.Fatal("mismatched original identity did not refuse before target use")
		}
	}
	if _, e := captureOnlineProcessClaim(target, os.Getpid()); !errors.Is(e, Err) {
		t.Fatal("original descriptor accepted with an unrelated TGID")
	}
	if _, e := leaderWrite.Write([]byte{'l'}); e != nil || leaderWrite.Close() != nil {
		t.Fatal("exact owned leader exit control")
	}
	// The source-pinned pidfd_poll process branch must remain non-ready while
	// a leader thread is exited and another thread is alive. Reading this exact
	// created child's stat is only a test oracle, never the identity mechanism.
	proc, e := kernelRoot("/proc/"+strconv.Itoa(child.Process.Pid), unix.PROC_SUPER_MAGIC)
	if e != nil {
		t.Fatal("owned leader state oracle")
	}
	defer proc.Close()
	for {
		stat, e := kernelRead(proc, "stat", 16384)
		end := bytes.LastIndexByte(stat, ')')
		if e != nil || !bytes.HasPrefix(stat, []byte(strconv.Itoa(child.Process.Pid)+" (")) || end < 0 || ctx.Err() != nil {
			t.Fatal("owned exited-leader state observation")
		}
		fields := strings.Fields(string(stat[end+1:]))
		if len(fields) == 0 {
			t.Fatal("owned leader state framing")
		}
		if fields[0] == "Z" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// Newer kernels intentionally delay even PIDFD_THREAD readiness for an
	// exited leader: another thread may exec and assume its struct pid. The
	// distinct nonleader above supplies the real thread-ready positive; the
	// leader's THREAD descriptor remains a rejected process-witness input.
	groupWitness, e := openOnlineProcessWitness(claim)
	if e != nil {
		t.Fatal("original TGID disappeared while worker thread remained alive")
	}
	retired, observed := groupWitness.retired()
	if groupWitness.close() != nil || observed != nil || retired {
		t.Fatal("leader exit misclassified as whole-process retirement")
	}
	raw, e := json.Marshal(claim)
	if e != nil {
		t.Fatal("descriptive native claim encoding")
	}
	controlRead, controlWrite, e := os.Pipe()
	if e != nil {
		t.Fatal("owned witness control pipe")
	}
	defer controlRead.Close()
	defer controlWrite.Close()
	observer := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOnlineCleanupProcessWitnessChildNative$")
	observer.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "LC_ALL=C", "ANV_ONLINE_PROCESS_WITNESS_CHILD=nonparent"}
	observer.Stdin, observer.Stdout, observer.Stderr = bytes.NewReader(raw), null, null
	observer.ExtraFiles = []*os.File{controlWrite}
	if observer.Start() != nil {
		t.Fatal("owned nonparent verifier creation")
	}
	observerWaited := false
	defer func() {
		if !observerWaited {
			_ = observer.Process.Kill()
			_ = observer.Wait()
		}
	}()
	if controlWrite.Close() != nil || onlineWitnessStage(ctx, controlRead, "opened-nonparent\n") != nil {
		t.Fatal("new nonparent PIDFS witness did not prove original live process")
	}
	if _, e := w.Write([]byte{'x'}); e != nil || w.Close() != nil {
		t.Fatal("exact owned target completion/join")
	}
	waitErr := child.Wait()
	targetWaited = true
	if waitErr != nil {
		t.Fatal("exact owned target completion/join")
	}
	if onlineWitnessStage(ctx, controlRead, "original-group-retired\n") != nil {
		t.Fatal("new nonparent witness did not prove exact thread-group retirement")
	}
	waitErr = observer.Wait()
	observerWaited = true
	if waitErr != nil {
		t.Fatal("exact owned observer completion/join")
	}
	stale, e := openOnlineProcessWitness(claim)
	if stale != nil {
		_ = stale.close()
		t.Fatal("reaped original numeric TGID adopted")
	}
	if !errors.Is(e, Err) || e.Error() != onlineProcessRefused("process-missing").Error() && e.Error() != onlineProcessRefused("process-incarnation").Error() {
		t.Fatal("missing or reused TGID supplied retirement authority")
	}
	var u unix.Utsname
	var fs unix.Statfs_t
	if unix.Uname(&u) != nil || unix.Fstatfs(pidfd, &fs) != nil {
		t.Fatal("native compatibility observation")
	}
	facts, e := json.Marshal(struct {
		Kind              string `json:"kind"`
		Release           string `json:"kernel_release"`
		Architecture      string `json:"architecture"`
		Magic             int64  `json:"pidfs_magic"`
		UniqueMount       bool   `json:"unique_mount_support"`
		NonreuseQualified bool   `json:"kernel_source_nonreuse_qualified"`
		CleanupAuthority  bool   `json:"cleanup_authority"`
	}{"anv-online-pidfs-compatibility-observations-1", unix.ByteSliceToString(u.Release[:]), runtime.GOARCH, int64(fs.Type), true, false, false})
	if e != nil {
		t.Fatal("native compatibility facts encoding")
	}
	t.Log("ANV_ONLINE_RECOVERY_PIDFS_COMPATIBILITY_FACTS " + string(facts))
	t.Log("ANV_ONLINE_RECOVERY_PIDFS_PROCESS_WITNESS_PASS")
}

func TestOnlineCleanupProcessWitnessChildNative(t *testing.T) {
	mode := os.Getenv("ANV_ONLINE_PROCESS_WITNESS_CHILD")
	if mode == "" {
		t.Skip("private fixed process-witness child only")
	}
	if !nativeChangesSupported() {
		t.Fatal("native process witness role")
	}
	if mode != "nonparent" {
		t.Fatal("unknown private process witness role")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	var claim onlineProcessClaim
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e != nil || len(raw) > 4096 || decoder.Decode(&claim) != nil {
		t.Fatal("bounded process identity claim")
	}
	canonical, e := json.Marshal(claim)
	if e != nil || !bytes.Equal(raw, canonical) {
		t.Fatal("canonical process identity claim")
	}
	witness, e := openOnlineProcessWitness(claim)
	if e != nil {
		t.Fatal("original process incarnation reopen")
	}
	defer func() {
		if witness.close() != nil {
			t.Error("nonparent process witness closure")
		}
	}()
	var info unix.Siginfo
	witnessFD, e := onlineProcessFD(witness.file)
	if e != nil {
		t.Fatal("held nonparent witness descriptor")
	}
	if e := unix.Waitid(unix.P_PIDFD, witnessFD, &info, unix.WEXITED|unix.WNOHANG, nil); !errors.Is(e, unix.ECHILD) {
		t.Fatal("verifier must really be a nonparent, with no wait/reaping authority")
	}
	if retired, e := witness.retired(); e != nil || retired {
		t.Fatal("live original thread group was not held")
	}
	unix.CloseOnExec(3)
	control := os.NewFile(3, "owned-process-witness-test-control")
	defer control.Close()
	if _, e := fmt.Fprintln(control, "opened-nonparent"); e != nil {
		t.Fatal("nonparent readiness control")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		retired, e := witness.retired()
		if e != nil || ctx.Err() != nil {
			t.Fatal("original thread-group retirement observation")
		}
		if retired {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if _, e := fmt.Fprintln(control, "original-group-retired"); e != nil {
		t.Fatal("nonparent retirement control")
	}
}
