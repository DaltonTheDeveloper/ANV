//go:build darwin

package ownerterminal

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A timed-out native child can still own a terminal or a copy of a pipe. Keep
// that exact cohort, including its waiter, instead of closing/reusing its FDs.
type darwinTestCohort struct {
	files    []*os.File
	cmd      *exec.Cmd
	waited   chan error
	readers  []<-chan struct{}
	joined   bool
	retained bool
}

var retainedDarwinTests struct {
	sync.Mutex
	cohorts []*darwinTestCohort
}

func (c *darwinTestCohort) own(t *testing.T, f *os.File) {
	c.files = append(c.files, f)
	t.Cleanup(func() {
		if !c.retained {
			if e := f.Close(); e != nil && !errors.Is(e, os.ErrClosed) {
				t.Error("owned native fixture descriptor close refused")
			}
		}
	})
}

func (c *darwinTestCohort) retain() {
	if !c.retained {
		c.retained = true
		retainedDarwinTests.Lock()
		retainedDarwinTests.cohorts = append(retainedDarwinTests.cohorts, c)
		retainedDarwinTests.Unlock()
	}
}

func darwinTestWait(waited <-chan error, deadline time.Time) (error, bool) {
	select {
	case e := <-waited:
		return e, true
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case e := <-waited:
		return e, true
	case <-timer.C:
		return nil, false
	}
}

func (c *darwinTestCohort) start(t *testing.T, ctx context.Context, cmd *exec.Cmd) {
	t.Helper()
	if e := cmd.Start(); e != nil {
		t.Fatal("owned native fixture child start refused")
	}
	c.cmd, c.waited = cmd, make(chan error, 1)
	go func() { c.waited <- cmd.Wait() }() // Exactly one waiter for this child.
	t.Cleanup(func() {
		deadline, ok := ctx.Deadline()
		if !ok {
			c.retain()
			t.Error("native fixture join has no deadline; exact cohort retained")
			return
		}
		// This never targets a guessed PID or a replacement process. Cleanup
		// remains within the original test deadline, even on failed assertions.
		if !c.joined {
			if e := cmd.Process.Kill(); e != nil && !errors.Is(e, os.ErrProcessDone) {
				t.Error("exact native fixture child termination refused")
			}
			_, c.joined = darwinTestWait(c.waited, deadline)
			if !c.joined {
				c.retain()
				t.Error("native fixture child join unknown; exact cohort retained")
				return
			}
		}
		for _, done := range c.readers {
			if !darwinTestJoined(done, deadline) {
				c.retain()
				t.Error("native fixture reader join unknown; exact cohort retained")
				return
			}
		}
	})
}

func darwinTestJoined(done <-chan struct{}, deadline time.Time) bool {
	select {
	case <-done:
		return true
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func darwinTestStage(value string) bool {
	for _, known := range []string{"before-open", "before-raw", "before-output", "ready", "before-read", "before-resize", "before-read-cancel", "before-write-cancel", "write-cancelled", "before-finish", "before-first-finish", "after-first-finish", "before-read-join", "after-read-join", "before-second-finish", "after-second-finish", "before-restore-check", "finished"} {
		if value == known {
			return true
		}
	}
	parts := strings.Split(value, ":")
	if len(parts) != 2 || (parts[0] != "refused-open" && parts[0] != "refused-raw" && parts[0] != "refused-output" && parts[0] != "refused-finish" && parts[0] != "refused-read-join" && parts[0] != "refused-second-finish") {
		return false
	}
	for _, known := range []string{"raw-mode-mismatch", "attributes-before-raw", "descriptor-flags", "attribute-alias-mismatch", "foreground", "session-changed", "standard-handle-changed", "errno-not-terminal", "errno-bad-fd", "errno-io", "errno-permission", "errno-argument", "errno-no-device-address", "errno-no-device", "errno-unsupported", "errno-no-system-call", "io-closed-pipe", "io-eof", "io-no-progress", "descriptor-closed", "context-cancelled", "context-deadline", "restoration-mismatch", "restoration-pendin-only", "restoration-vmin-vtime-only", "restoration-pendin-vmin-vtime-only", "restoration-other-fields", "missing-error", "join-deadline", "short-output", "other-native-refusal"} {
		if parts[1] == known {
			return true
		}
	}
	return false
}

func darwinTestRefusal(phase string, e error) string {
	class := "other-native-refusal"
	if e == nil {
		class = "short-output"
	} else {
		for _, entry := range []struct{ message, class string }{
			{"raw mode did not match", "raw-mode-mismatch"},
			{"attributes changed before raw mode", "attributes-before-raw"},
			{"descriptor flags did not match", "descriptor-flags"},
			{"attributes do not match its standard handles", "attribute-alias-mismatch"},
			{"foreground", "foreground"},
			{"owner terminal process or session changed", "session-changed"},
			{"owner terminal standard handle changed", "standard-handle-changed"},
			{"owner terminal mode restoration did not match: pendin-vmin-vtime-only", "restoration-pendin-vmin-vtime-only"},
			{"owner terminal mode restoration did not match: pendin-only", "restoration-pendin-only"},
			{"owner terminal mode restoration did not match: vmin-vtime-only", "restoration-vmin-vtime-only"},
			{"owner terminal mode restoration did not match: other-fields", "restoration-other-fields"},
			{"owner terminal mode restoration did not match", "restoration-mismatch"},
		} {
			if strings.Contains(e.Error(), entry.message) {
				class = entry.class
				break
			}
		}
		if class == "other-native-refusal" {
			for _, entry := range []struct {
				err   error
				class string
			}{{syscall.ENOTTY, "errno-not-terminal"}, {syscall.EBADF, "errno-bad-fd"}, {syscall.EIO, "errno-io"}, {syscall.EPERM, "errno-permission"}, {syscall.EINVAL, "errno-argument"},
				{syscall.ENXIO, "errno-no-device-address"}, {syscall.ENODEV, "errno-no-device"},
				{syscall.ENOTSUP, "errno-unsupported"}, {syscall.EOPNOTSUPP, "errno-unsupported"}, {syscall.ENOSYS, "errno-no-system-call"},
				{io.ErrClosedPipe, "io-closed-pipe"}, {io.EOF, "io-eof"}, {io.ErrNoProgress, "io-no-progress"}, {os.ErrClosed, "descriptor-closed"},
				{context.Canceled, "context-cancelled"}, {context.DeadlineExceeded, "context-deadline"}} {
				if errors.Is(e, entry.err) {
					class = entry.class
					break
				}
			}
		}
	}
	return "refused-" + phase + ":" + class
}

type darwinTestStageResult struct {
	value string
	valid bool
}

func darwinTestStages(ctx context.Context, input *os.File) (<-chan darwinTestStageResult, <-chan struct{}) {
	stages, done := make(chan darwinTestStageResult, 1), make(chan struct{})
	go func() {
		defer close(done)
		defer close(stages)
		reader := bufio.NewReaderSize(input, 128)
		for {
			line, e := reader.ReadSlice('\n')
			value := strings.TrimSuffix(string(line), "\n")
			valid := e == nil && darwinTestStage(value)
			select {
			case stages <- darwinTestStageResult{value, valid}:
			case <-ctx.Done():
				return
			}
			if !valid {
				return
			}
		}
	}()
	return stages, done
}

type darwinTestDiscardOutcome struct {
	bytes int64
	kind  string
}

// Only synthetic negative-helper output is discarded. A session leader's XNU
// exit drains its controlling terminal, so Wait cannot join while its exact
// retained master is left unread. Output is never an assertion or public log.
func darwinTestDiscardMaster(ctx context.Context, fd int, limit int64) (<-chan darwinTestDiscardOutcome, <-chan struct{}) {
	outcome, done := make(chan darwinTestDiscardOutcome, 1), make(chan struct{})
	go func() {
		defer close(done)
		var total int64
		end := func(kind string) { outcome <- darwinTestDiscardOutcome{total, kind} }
		if ctx == nil || fd < 3 || int64(fd) > 1<<31-1 || limit <= 0 || limit > 64<<10 {
			end("invalid-request")
			return
		}
		b := make([]byte, 4096)
		defer clear(b)
		for {
			if e := ctx.Err(); e != nil {
				if errors.Is(e, context.Canceled) {
					end("cancelled")
				} else {
					end("deadline")
				}
				return
			}
			wait := 50
			if deadline, ok := ctx.Deadline(); ok {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					end("deadline")
					return
				}
				if remaining < 50*time.Millisecond {
					wait = int(remaining / time.Millisecond)
				}
			}
			p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if _, e := unix.Poll(p, wait); e != nil {
				if e == unix.EINTR {
					continue
				}
				end("poll-refused")
				return
			}
			if ctx.Err() != nil {
				continue
			}
			if p[0].Revents & ^int16(unix.POLLIN|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 || p[0].Revents&(unix.POLLNVAL|unix.POLLERR) != 0 {
				end("poll-refused")
				return
			}
			if p[0].Revents&unix.POLLIN == 0 {
				if p[0].Revents&unix.POLLHUP != 0 {
					end("eof")
					return
				}
				continue
			}
			want := int64(len(b))
			if remaining := limit - total + 1; remaining < want {
				want = remaining
			}
			n, e := unix.Read(fd, b[:int(want)])
			if n > 0 {
				total += int64(n)
			}
			if total > limit {
				end("byte-ceiling")
				return
			}
			if e == unix.EAGAIN || e == unix.EINTR {
				continue
			}
			if e != nil {
				end("read-refused")
				return
			}
			if n == 0 {
				end("eof")
				return
			}
		}
	}()
	return outcome, done
}

func TestDarwinFixturePrivateDiscardBoundsCancellationAndJoin(t *testing.T) {
	for _, mode := range []string{"eof", "ceiling", "cancelled", "deadline", "invalid-limit"} {
		t.Run(mode, func(t *testing.T) {
			cohort := &darwinTestCohort{}
			r, w, e := os.Pipe()
			if e != nil {
				t.Fatal("private pipe refused")
			}
			cohort.own(t, r)
			cohort.own(t, w)
			raw, e := r.SyscallConn()
			if e != nil {
				t.Fatal("private pipe reference refused")
			}
			fd := -1
			var flagErr error
			if raw.Control(func(value uintptr) { fd = int(value); flagErr = unix.SetNonblock(fd, true) }) != nil || flagErr != nil {
				t.Fatal("owned private pipe nonblocking setup refused")
			}
			flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if e != nil || flags&unix.O_NONBLOCK == 0 {
				t.Fatal("owned private pipe flags refused")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if mode == "deadline" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
			}
			defer cancel()
			limit := int64(1024)
			if mode == "invalid-limit" {
				limit = 0
			}
			outcome, done := darwinTestDiscardMaster(ctx, fd, limit)
			deadline := time.Now().Add(time.Second)
			defer func() {
				cancel()
				if !darwinTestJoined(done, deadline) {
					cohort.retain()
					t.Error("private discard control join unknown; descriptors retained")
				}
			}()
			var writer <-chan error
			payload := []byte("synthetic helper output")
			if mode == "ceiling" {
				payload = bytes.Repeat([]byte{'x'}, 1025)
			}
			if mode == "eof" || mode == "ceiling" {
				joined := make(chan error, 1)
				writer = joined
				go func() {
					n, writeErr := w.Write(payload)
					if n != len(payload) {
						writeErr = errors.Join(writeErr, io.ErrShortWrite)
					}
					joined <- errors.Join(writeErr, w.Close())
				}()
			} else if mode == "cancelled" {
				cancel()
			}
			if !darwinTestJoined(done, deadline) {
				cohort.retain()
				t.Fatal("private discard control did not join")
			}
			observed := <-outcome
			expected := map[string]string{"eof": "eof", "ceiling": "byte-ceiling", "cancelled": "cancelled", "deadline": "deadline", "invalid-limit": "invalid-request"}[mode]
			if observed.kind != expected || observed.bytes > 1025 {
				t.Fatal("closed bounded discard result changed")
			}
			if (mode == "eof" || mode == "ceiling") && observed.bytes != int64(len(payload)) {
				t.Fatal("private bytes were not charged exactly")
			}
			if writer != nil {
				if e, joined := darwinTestWait(writer, deadline); !joined || e != nil {
					cohort.retain()
					t.Fatal("private writer control did not join")
				}
			}
			if after, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); e != nil || after != flags {
				t.Fatal("private discard changed descriptor flags")
			}
		})
	}
}

func TestDarwinFixtureJoinBudgetAndClosedStageProtocol(t *testing.T) {
	// Pure deadline/protocol controls, not a substitute for native PTY work.
	unknown := make(chan error)
	if _, joined := darwinTestWait(unknown, time.Now().Add(10*time.Millisecond)); joined {
		t.Fatal("unjoined child acquired a known outcome")
	}
	known := make(chan error, 1)
	sentinel := errors.New("synthetic joined child refusal")
	known <- sentinel
	if e, joined := darwinTestWait(known, time.Now().Add(-time.Second)); !joined || !errors.Is(e, sentinel) {
		t.Fatal("known joined refusal was lost")
	}
	unfinished := make(chan struct{})
	if darwinTestJoined(unfinished, time.Now().Add(-time.Second)) {
		t.Fatal("unfinished reader acquired a close grant")
	}
	close(unfinished)
	if !darwinTestJoined(unfinished, time.Now().Add(-time.Second)) {
		t.Fatal("known reader join was lost")
	}
	for _, unknown := range []string{"", "before-open\nsecret", "refused-private/path", "sk-synthetic-must-not-be-logged"} {
		if darwinTestStage(unknown) {
			t.Fatal("unreviewed stage accepted")
		}
	}
	// These are synthetic error-chain controls, not observations of Darwin
	// readiness or an admission/cleanup exception. The actual helper supplies
	// its unchanged error; only this finite classification enters the stage pipe.
	for _, entry := range []struct {
		err   error
		class string
	}{
		{syscall.ENXIO, "errno-no-device-address"}, {syscall.ENODEV, "errno-no-device"},
		{syscall.ENOTSUP, "errno-unsupported"}, {syscall.EOPNOTSUPP, "errno-unsupported"}, {syscall.ENOSYS, "errno-no-system-call"},
		{io.ErrClosedPipe, "io-closed-pipe"}, {io.EOF, "io-eof"}, {io.ErrNoProgress, "io-no-progress"}, {os.ErrClosed, "descriptor-closed"},
		{context.Canceled, "context-cancelled"}, {context.DeadlineExceeded, "context-deadline"},
		{errors.New("owner terminal standard handle changed"), "standard-handle-changed"},
		{errors.New("owner terminal process or session changed"), "session-changed"},
		{errors.New("private synthetic unclassified error"), "other-native-refusal"},
	} {
		got := darwinTestRefusal("output", fmt.Errorf("private synthetic prefix: %w", entry.err))
		if got != "refused-output:"+entry.class || !darwinTestStage(got) || strings.Contains(got, "private") {
			t.Fatal("closed native error-chain classification changed")
		}
	}
	for _, phase := range []string{"finish", "read-join", "second-finish"} {
		for _, entry := range []struct {
			err   error
			class string
		}{
			{errors.New("owner terminal mode restoration did not match"), "restoration-mismatch"},
			{errors.New("owner terminal mode restoration did not match: pendin-only"), "restoration-pendin-only"},
			{errors.New("owner terminal mode restoration did not match: vmin-vtime-only"), "restoration-vmin-vtime-only"},
			{errors.New("owner terminal mode restoration did not match: pendin-vmin-vtime-only"), "restoration-pendin-vmin-vtime-only"},
			{errors.New("owner terminal mode restoration did not match: other-fields"), "restoration-other-fields"},
			{fmt.Errorf("restore owner terminal mode: %w", syscall.EIO), "errno-io"},
			{fmt.Errorf("verify restored owner terminal mode: %w", syscall.ENXIO), "errno-no-device-address"},
			{io.ErrClosedPipe, "io-closed-pipe"}, {io.EOF, "io-eof"},
			{context.Canceled, "context-cancelled"}, {context.DeadlineExceeded, "context-deadline"},
		} {
			got := darwinTestRefusal(phase, entry.err)
			if got != "refused-"+phase+":"+entry.class || !darwinTestStage(got) {
				t.Fatal("closed finish/read-join observation changed")
			}
		}
	}
	for _, value := range []string{"before-first-finish", "after-first-finish", "before-read-join", "after-read-join", "before-second-finish", "after-second-finish", "refused-read-join:missing-error", "refused-read-join:join-deadline"} {
		if !darwinTestStage(value) {
			t.Fatal("fixed finish observation rejected")
		}
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stages, done := darwinTestStages(ctx, r)
	refusal := darwinTestRefusal("raw", errors.New("owner terminal raw mode did not match"))
	private := "synthetic-private-path-or-error-not-for-log"
	if got := darwinTestRefusal("open", fmt.Errorf("%s: %w", private, syscall.ENOTTY)); got != "refused-open:errno-not-terminal" || strings.Contains(got, private) || !darwinTestStage(got) {
		t.Fatal("native refusal classification was not closed")
	}
	if _, e = io.WriteString(w, "before-open\n"+refusal+"\n"+darwinTestRefusal("finish", errors.New("owner terminal mode restoration did not match"))+"\n"); e != nil || w.Close() != nil {
		t.Fatal("synthetic stage writer")
	}
	for _, want := range []string{"before-open", "refused-raw:raw-mode-mismatch", "refused-finish:restoration-mismatch"} {
		select {
		case got := <-stages:
			if !got.valid || got.value != want {
				t.Fatal("closed first-failure stage lost")
			}
		case <-ctx.Done():
			t.Fatal("closed stage deadline")
		}
	}
	deadline, _ := ctx.Deadline()
	if !darwinTestJoined(done, deadline) {
		t.Fatal("owned stage reader not joined")
	}
}

func darwinTestPTY(t *testing.T, cohort *darwinTestCohort, rows, cols uint16) (*os.File, *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "owned-darwin-test-master")
	cohort.own(t, master)
	for _, request := range []uint{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
		if err = unix.IoctlSetInt(fd, request, 0); err != nil {
			t.Fatal(err)
		}
	}
	var name [128]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0])))
	if errno != 0 {
		t.Fatal(errno)
	}
	end := bytes.IndexByte(name[:], 0)
	if end <= 0 || !strings.HasPrefix(string(name[:end]), "/dev/ttys") {
		t.Fatal("unqualified native PTY slave name")
	}
	slaveFD, err := unix.Open(string(name[:end]), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	slave := os.NewFile(uintptr(slaveFD), "owned-darwin-test-slave")
	cohort.own(t, slave)
	if err = unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols}); err != nil {
		t.Fatal(err)
	}
	return master, slave
}

func darwinTestCommand(ctx context.Context, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDarwinOwnerTerminalProcess$")
	cmd.Env = append(os.Environ(), "ANV_DARWIN_TERMINAL_TEST="+mode)
	return cmd
}

func darwinTestMasterFD(t *testing.T, master *os.File) int {
	t.Helper()
	// File.Fd can change a pollable file's status flags. The cohort owns this
	// exact File until all users join, so obtain its descriptor without that
	// conversion and require nonblocking native test I/O throughout.
	raw, e := master.SyscallConn()
	if e != nil {
		t.Fatal("owned native master reference refused")
	}
	fd := -1
	if raw.Control(func(value uintptr) { fd = int(value) }) != nil || fd < 3 {
		t.Fatal("owned native master descriptor refused")
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil || flags&unix.O_NONBLOCK == 0 {
		t.Fatal("owned native master must remain nonblocking")
	}
	return fd
}

func darwinTestReadMaster(ctx context.Context, fd int, want []byte) error {
	got := make([]byte, 0, len(want))
	for len(got) < len(want) {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(p, 50); err != nil && err != unix.EINTR {
			return err
		}
		if p[0].Revents&unix.POLLIN == 0 {
			if p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return io.ErrUnexpectedEOF
			}
			continue
		}
		b := make([]byte, len(want)-len(got))
		n, err := unix.Read(fd, b)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		got = append(got, b[:n]...)
	}
	if !bytes.Equal(got, want) {
		return errors.New("owned terminal output changed")
	}
	return nil
}

// This uses a newly allocated native PTY and a fresh session/process. It never
// replaces the test runner's standard descriptors or controlling terminal.
func TestDarwinOwnedTerminalRoundTripResizeCancelAndRestore(t *testing.T) {
	cohort := &darwinTestCohort{}
	master, slave := darwinTestPTY(t, cohort, 31, 97)
	masterFD := darwinTestMasterFD(t, master)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cohort.own(t, controlRead)
	cohort.own(t, controlWrite)
	cmd := darwinTestCommand(ctx, "roundtrip")
	cmd.Stdin, cmd.Stdout, cmd.ExtraFiles = slave, slave, []*os.File{controlWrite}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	cohort.start(t, ctx, cmd)
	if e := controlWrite.Close(); e != nil {
		t.Fatal("owned native stage writer close refused")
	}
	stages, stagesDone := darwinTestStages(ctx, controlRead)
	cohort.readers = append(cohort.readers, stagesDone)
	lastStage := "none"
	expect := func(want string) {
		t.Helper()
		for {
			select {
			case observed, ok := <-stages:
				if !ok || !observed.valid {
					t.Fatalf("native helper stage refused before cleanup; required=%s last_closed_stage=%s", want, lastStage)
				}
				lastStage = observed.value
				if strings.HasPrefix(lastStage, "refused-") {
					t.Fatalf("native helper predicate refused before cleanup; required=%s last_closed_stage=%s", want, lastStage)
				}
				if lastStage == want {
					return
				}
			case <-ctx.Done():
				cohort.retain() // The stage reader can still own its exact pipe.
				t.Fatalf("native helper stage deadline before cleanup; required=%s last_closed_stage=%s", want, lastStage)
			}
		}
	}
	expect("ready")
	if err = darwinTestReadMaster(ctx, masterFD, []byte("anv-native-owner-output")); err != nil {
		t.Fatal("owned native output refused before cleanup")
	}
	if err = unix.IoctlSetWinsize(masterFD, unix.TIOCSWINSZ, &unix.Winsize{Row: 41, Col: 123}); err != nil {
		t.Fatal(err)
	}
	if n, e := unix.Write(masterFD, []byte{'x', '\r', 0x1b}); e != nil || n != 3 {
		t.Fatalf("owned PTY input: %d / %v", n, e)
	}
	// Do not drain output until the child has proved cancellation against a full
	// native PTY output queue. The separate pipe carries only test stage names.
	expect("write-cancelled")
	drainCtx, drainCancel := context.WithCancel(ctx)
	drained := make(chan struct{})
	cohort.readers = append(cohort.readers, drained)
	go func() {
		defer close(drained)
		b := make([]byte, 32768)
		for drainCtx.Err() == nil {
			p := []unix.PollFd{{Fd: int32(masterFD), Events: unix.POLLIN}}
			if _, e := unix.Poll(p, 50); e != nil && e != unix.EINTR {
				return
			}
			if p[0].Revents&unix.POLLIN != 0 {
				_, _ = unix.Read(masterFD, b)
			} else if p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return
			}
		}
	}()
	expect("finished")
	deadline, _ := ctx.Deadline()
	err, cohort.joined = darwinTestWait(cohort.waited, deadline)
	drainCancel()
	if !cohort.joined {
		cohort.retain()
		t.Fatal("native owner helper join unknown; exact cohort retained")
	}
	select {
	case <-drained:
	case <-ctx.Done():
		cohort.retain()
		t.Fatal("native fixture drain join unknown; exact cohort retained")
	}
	select {
	case <-stagesDone:
	case <-ctx.Done():
		cohort.retain()
		t.Fatal("native fixture stage reader join unknown; exact cohort retained")
	}
	if err != nil {
		t.Fatal("native owner helper exit refused after checked join")
	}
}

func TestDarwinOwnerTerminalRefusesRedirectedAndInvalidGeometry(t *testing.T) {
	for _, mode := range []string{"redirected", "zero-size", "oversized", "background", "closed-stderr", "restore-drift"} {
		t.Run(mode, func(t *testing.T) {
			rows := uint16(31)
			if mode == "zero-size" {
				rows = 0
			} else if mode == "oversized" {
				rows = 4097
			}
			cohort := &darwinTestCohort{}
			master, slave := darwinTestPTY(t, cohort, rows, 97)
			masterFD := darwinTestMasterFD(t, master)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			discardCtx, discardCancel := context.WithCancel(ctx)
			discardOutcome, discardDone := darwinTestDiscardMaster(discardCtx, masterFD, 64<<10)
			cohort.readers = append(cohort.readers, discardDone)
			stopDiscard := func() bool {
				discardCancel()
				return darwinTestJoined(discardDone, deadline)
			}
			defer func() {
				if !stopDiscard() {
					cohort.retain()
					t.Error("native private discard join unknown; exact cohort retained")
				}
			}()
			cmd := darwinTestCommand(ctx, mode)
			cmd.Stdin, cmd.Stdout = slave, slave
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if mode == "redirected" {
				cmd.Stdout = io.Discard
			}
			cohort.start(t, ctx, cmd)
			waitError, joined := darwinTestWait(cohort.waited, deadline)
			cohort.joined = joined
			if !cohort.joined {
				cohort.retain()
				t.Fatal("native refusal helper join unknown; exact cohort retained")
			}
			if !stopDiscard() {
				cohort.retain()
				t.Fatal("native private discard join unknown; exact cohort retained")
			}
			if waitError != nil {
				t.Fatal("native refusal helper exit refused after checked join")
			}
			discarded := <-discardOutcome // Closed done guarantees its bounded outcome.
			if discarded.bytes > 64<<10 || (discarded.kind != "cancelled" && discarded.kind != "eof") {
				t.Fatal("native private discard refused")
			}
		})
	}
}

func TestDarwinOwnerTerminalProcess(t *testing.T) {
	mode := os.Getenv("ANV_DARWIN_TERMINAL_TEST")
	if mode == "" {
		t.Skip("native PTY subprocess only")
	}
	if mode == "background" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := darwinTestCommand(ctx, "refuse-background")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if mode == "closed-stderr" {
		if err := unix.Close(2); err != nil {
			t.Fatal(err)
		}
		native, err := openNative()
		if err == nil {
			_ = native.finish()
			t.Fatal("closed standard descriptor slot was admitted")
		}
		if _, err = unix.FcntlInt(2, unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatal("native open replaced a closed standard descriptor")
		}
		return
	}
	if mode == "restore-drift" {
		before, err := unix.IoctlGetTermios(1, unix.TIOCGETA)
		if err != nil {
			t.Fatal(err)
		}
		native, err := openNative()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = native.finish() })
		if err = native.enterRaw(); err != nil {
			t.Fatal(err)
		}
		if err = unix.Close(0); err != nil {
			t.Fatal(err)
		}
		if err = native.finish(); err == nil {
			t.Fatal("borrowed-handle drift did not refuse final authority")
		}
		after, err := unix.IoctlGetTermios(1, unix.TIOCGETA)
		if err != nil || *after != *before {
			t.Fatal("owned descriptor failed to restore after borrowed-handle drift")
		}
		if _, err = unix.FcntlInt(0, unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatal("restoration replaced the closed borrowed descriptor")
		}
		return
	}
	if mode != "roundtrip" {
		native, err := openNative()
		if err == nil {
			_ = native.finish()
			t.Fatal("non-foreground, redirected or invalid-geometry terminal was admitted")
		}
		return
	}
	control := os.NewFile(3, "owned-test-stage-pipe")
	defer control.Close()
	stage := func(s string) {
		t.Helper()
		if _, err := fmt.Fprintln(control, s); err != nil {
			t.Fatal(err)
		}
	}
	stage("before-open")
	before, err := unix.IoctlGetTermios(0, unix.TIOCGETA)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := unix.FcntlInt(0, unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	native, err := openNative()
	if err != nil {
		stage(darwinTestRefusal("open", err))
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = native.finish() })
	own := native.(*darwinTerminal)
	ownedFD := own.fd
	if f, e := unix.FcntlInt(uintptr(ownedFD), unix.F_GETFD, 0); e != nil || f&unix.FD_CLOEXEC == 0 {
		t.Fatal("owned terminal handle lacks close-on-exec")
	}
	if rows, cols, e := native.size(); e != nil || rows != 31 || cols != 97 {
		t.Fatalf("initial geometry: %d x %d / %v", rows, cols, e)
	}
	stage("before-raw")
	if err = native.enterRaw(); err != nil {
		stage(darwinTestRefusal("raw", err))
		t.Fatal(err)
	}
	stage("before-output")
	if n, e := native.write(context.Background(), []byte("anv-native-owner-output")); e != nil || n != len("anv-native-owner-output") {
		stage(darwinTestRefusal("output", e))
		t.Fatalf("owned output: %d / %v", n, e)
	}
	stage("ready")
	stage("before-read")
	input := make([]byte, 3)
	for at := 0; at < len(input); {
		n, e := native.read(context.Background(), input[at:])
		if e != nil {
			t.Fatal(e)
		}
		at += n
	}
	if !bytes.Equal(input, []byte{'x', '\r', 0x1b}) {
		t.Fatal("raw owner input changed")
	}
	stage("before-resize")
	if rows, cols, e := native.size(); e != nil || rows != 41 || cols != 123 {
		t.Fatalf("resized geometry: %d x %d / %v", rows, cols, e)
	}
	stage("before-read-cancel")
	readCtx, cancelRead := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if _, e := native.read(readCtx, make([]byte, 1)); !errors.Is(e, context.DeadlineExceeded) {
		cancelRead()
		t.Fatalf("native read cancellation: %v", e)
	}
	cancelRead()
	stage("before-write-cancel")
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if n, e := native.write(writeCtx, bytes.Repeat([]byte{'x'}, 4<<20)); !errors.Is(e, context.DeadlineExceeded) || n >= 4<<20 {
		cancelWrite()
		t.Fatalf("native blocked write cancellation: %d / %v", n, e)
	}
	cancelWrite()
	stage("write-cancelled")
	stage("before-finish")
	readDone := make(chan error, 1)
	go func() { _, e := native.read(context.Background(), make([]byte, 1)); readDone <- e }()
	stage("before-first-finish")
	if err = native.finish(); err != nil {
		stage(darwinTestRefusal("finish", err))
		t.Fatal(err)
	}
	stage("after-first-finish")
	stage("before-read-join")
	select {
	case e := <-readDone:
		if !errors.Is(e, io.ErrClosedPipe) {
			if e == nil {
				stage("refused-read-join:missing-error")
			} else {
				stage(darwinTestRefusal("read-join", e))
			}
			t.Fatalf("finish did not cancel native input: %v", e)
		}
	case <-time.After(2 * time.Second):
		stage("refused-read-join:join-deadline")
		t.Fatal("native input was not joined")
	}
	stage("after-read-join")
	stage("before-second-finish")
	if err = native.finish(); err != nil {
		stage(darwinTestRefusal("second-finish", err))
		t.Fatal(err)
	}
	stage("after-second-finish")
	stage("before-restore-check")
	after, err := unix.IoctlGetTermios(0, unix.TIOCGETA)
	if err != nil || *after != *before {
		t.Fatal("native termios was not exactly restored")
	}
	if afterFlags, e := unix.FcntlInt(0, unix.F_GETFL, 0); e != nil || afterFlags != flags {
		t.Fatal("borrowed standard-input flags changed")
	}
	if _, e := unix.FcntlInt(uintptr(ownedFD), unix.F_GETFD, 0); !errors.Is(e, unix.EBADF) {
		t.Fatal("owned native descriptor was not retired")
	}
	if _, _, e := native.size(); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal("retired native descriptor was reused")
	}
	if _, e := native.read(context.Background(), make([]byte, 1)); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal("read reused a retired native descriptor")
	}
	if _, e := native.write(context.Background(), []byte("x")); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal("write reused a retired native descriptor")
	}
	stage("finished")
}
