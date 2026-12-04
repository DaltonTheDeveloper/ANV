//go:build linux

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
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func linuxTestPTY(t *testing.T, rows, cols uint16) (*os.File, *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "owned-linux-test-master")
	t.Cleanup(func() { _ = master.Close() })
	if err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slaveFD, err := unix.Open(fmt.Sprintf("/dev/pts/%d", number), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	slave := os.NewFile(uintptr(slaveFD), "owned-linux-test-slave")
	t.Cleanup(func() { _ = slave.Close() })
	if err = unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols}); err != nil {
		t.Fatal(err)
	}
	return master, slave
}

func linuxTestCommand(ctx context.Context, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLinuxOwnerTerminalProcess$")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/", "LANG=C.UTF-8", "ANV_LINUX_TERMINAL_TEST=" + mode}
	return cmd
}

func linuxTestReadMaster(ctx context.Context, fd int, want []byte) error {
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
func TestLinuxOwnedTerminalRoundTripResizeCancelAndRestore(t *testing.T) {
	master, slave := linuxTestPTY(t, 31, 97)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	controlRead, controlWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer controlRead.Close()
	defer controlWrite.Close()
	cmd := linuxTestCommand(ctx, "roundtrip")
	cmd.Stdin, cmd.Stdout, cmd.ExtraFiles = slave, slave, []*os.File{controlWrite}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = controlWrite.Close()
	reader := bufio.NewReader(controlRead)
	expect := func(want string) {
		t.Helper()
		line, e := reader.ReadString('\n')
		if e != nil || line != want+"\n" {
			cancel()
			_ = cmd.Wait()
			t.Fatalf("native helper stage %q: %q / %v / %s", want, line, e, stderr.String())
		}
	}
	expect("ready")
	if err = linuxTestReadMaster(ctx, int(master.Fd()), []byte("anv-native-owner-output")); err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	if err = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 41, Col: 123}); err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatal(err)
	}
	if n, e := unix.Write(int(master.Fd()), []byte{'x', '\r', 0x1b}); e != nil || n != 3 {
		cancel()
		_ = cmd.Wait()
		t.Fatalf("owned PTY input: %d / %v", n, e)
	}
	// Do not drain output until the child has proved cancellation against a full
	// native PTY output queue. The separate pipe carries only test stage names.
	expect("write-cancelled")
	drainCtx, drainCancel := context.WithCancel(ctx)
	var drain sync.WaitGroup
	drain.Add(1)
	go func() {
		defer drain.Done()
		b := make([]byte, 32768)
		for drainCtx.Err() == nil {
			p := []unix.PollFd{{Fd: int32(master.Fd()), Events: unix.POLLIN}}
			if _, e := unix.Poll(p, 50); e != nil && e != unix.EINTR {
				return
			}
			if p[0].Revents&unix.POLLIN != 0 {
				_, _ = unix.Read(int(master.Fd()), b)
			} else if p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
				return
			}
		}
	}()
	expect("finished")
	err = cmd.Wait()
	drainCancel()
	drain.Wait()
	if err != nil {
		t.Fatalf("native owner helper: %v / %s", err, stderr.String())
	}
}

func TestLinuxOwnerTerminalRefusesRedirectedAndInvalidGeometry(t *testing.T) {
	for _, mode := range []string{"redirected", "zero-size", "oversized", "background", "closed-stderr", "restore-drift"} {
		t.Run(mode, func(t *testing.T) {
			rows := uint16(31)
			if mode == "zero-size" {
				rows = 0
			} else if mode == "oversized" {
				rows = 4097
			}
			master, slave := linuxTestPTY(t, rows, 97)
			_ = master
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := linuxTestCommand(ctx, mode)
			cmd.Stdin, cmd.Stdout = slave, slave
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if mode == "redirected" {
				cmd.Stdout = io.Discard
			}
			if err := cmd.Run(); err != nil {
				t.Fatalf("refusal helper: %v / %s", err, stderr.String())
			}
		})
	}
}

func TestLinuxOwnerTerminalProcess(t *testing.T) {
	mode := os.Getenv("ANV_LINUX_TERMINAL_TEST")
	if mode == "" {
		t.Skip("native PTY subprocess only")
	}
	if mode == "background" {
		cmd := linuxTestCommand(context.Background(), "refuse-background")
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
		before, err := unix.IoctlGetTermios(1, unix.TCGETS)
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
		after, err := unix.IoctlGetTermios(1, unix.TCGETS)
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
	before, err := unix.IoctlGetTermios(0, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	flags, err := unix.FcntlInt(0, unix.F_GETFL, 0)
	if err != nil {
		t.Fatal(err)
	}
	native, err := openNative()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = native.finish() })
	own := native.(*linuxTerminal)
	ownedFD := own.fd
	if f, e := unix.FcntlInt(uintptr(ownedFD), unix.F_GETFD, 0); e != nil || f&unix.FD_CLOEXEC == 0 {
		t.Fatal("owned terminal handle lacks close-on-exec")
	}
	if rows, cols, e := native.size(); e != nil || rows != 31 || cols != 97 {
		t.Fatalf("initial geometry: %d x %d / %v", rows, cols, e)
	}
	if err = native.enterRaw(); err != nil {
		t.Fatal(err)
	}
	if n, e := native.write(context.Background(), []byte("anv-native-owner-output")); e != nil || n != len("anv-native-owner-output") {
		t.Fatalf("owned output: %d / %v", n, e)
	}
	stage("ready")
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
	if rows, cols, e := native.size(); e != nil || rows != 41 || cols != 123 {
		t.Fatalf("resized geometry: %d x %d / %v", rows, cols, e)
	}
	readCtx, cancelRead := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if _, e := native.read(readCtx, make([]byte, 1)); !errors.Is(e, context.DeadlineExceeded) {
		cancelRead()
		t.Fatalf("native read cancellation: %v", e)
	}
	cancelRead()
	farCtx, cancelFar := context.WithDeadline(context.Background(), time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC))
	cancelTimer := time.AfterFunc(25*time.Millisecond, cancelFar)
	if _, e := native.read(farCtx, make([]byte, 1)); !errors.Is(e, context.Canceled) {
		cancelTimer.Stop()
		cancelFar()
		t.Fatalf("far deadline cancellation: %v", e)
	}
	cancelTimer.Stop()
	cancelFar()
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 100*time.Millisecond)
	if n, e := native.write(writeCtx, bytes.Repeat([]byte{'x'}, 4<<20)); !errors.Is(e, context.DeadlineExceeded) || n >= 4<<20 {
		cancelWrite()
		t.Fatalf("native blocked write cancellation: %d / %v", n, e)
	}
	cancelWrite()
	stage("write-cancelled")
	readDone := make(chan error, 1)
	go func() { _, e := native.read(context.Background(), make([]byte, 1)); readDone <- e }()
	if err = native.finish(); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-readDone:
		if !errors.Is(e, io.ErrClosedPipe) {
			t.Fatalf("finish did not cancel native input: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("native input was not joined")
	}
	if err = native.finish(); err != nil {
		t.Fatal(err)
	}
	after, err := unix.IoctlGetTermios(0, unix.TCGETS)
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
