//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func terminalFixture(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fd, e := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("native PTY master", e)
	}
	master := os.NewFile(uintptr(fd), "synthetic-pty-master")
	t.Cleanup(func() { master.Close() })
	if unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0) != nil {
		t.Fatal("unlock native PTY")
	}
	number, e := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if e != nil {
		t.Fatal("native PTY number")
	}
	slaveFD, e := unix.Open(fmt.Sprintf("/dev/pts/%d", number), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("native PTY slave", e)
	}
	slave := os.NewFile(uintptr(slaveFD), "synthetic-pty-slave")
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func TestWorkPTYNativeTerminalCustody(t *testing.T) {
	if mode := os.Getenv("ANV_SYNTHETIC_TERMINAL_CHILD"); mode != "" {
		if mode == "resize-receiver" {
			signal.Ignore(syscall.SIGWINCH)
			time.Sleep(600 * time.Millisecond)
			updates := make(chan os.Signal, 1)
			signal.Notify(updates, syscall.SIGWINCH)
			defer signal.Stop(updates)
			select {
			case <-updates:
				fmt.Fprintln(os.Stderr, "TERMINAL_DELAYED_RESIZE_SIGNAL")
			case <-time.After(2 * time.Second):
				t.Fatal("no refresh after delayed listener")
			}
			return
		}
		if mode == "nested" {
			child := exec.Command(os.Args[0], "-test.run=^TestWorkPTYNativeTerminalCustody$")
			child.Env = []string{"ANV_SYNTHETIC_TERMINAL_CHILD=regular-job"}
			child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
			if child.Run() != nil {
				t.Fatal("regular shell-job shape")
			}
			return
		}
		if mode == "nonblocking" {
			if terminalControl(os.Stdin, func(fd int) error {
				flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
				if e != nil {
					return e
				}
				_, e = unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags|unix.O_NONBLOCK)
				return e
			}) != nil {
				t.Fatal("nonblocking native control")
			}
		}
		terminal, e := prepareWorkTerminal(os.Stdin, os.Stdout)
		if mode == "no-control" || mode == "other-output" || mode == "nonblocking" {
			if e == nil {
				terminal.finish()
				t.Fatal("foreign session/output admitted")
			}
			fmt.Fprintln(os.Stderr, "TERMINAL_REFUSED_BEFORE_RESOURCES")
			return
		}
		if e != nil {
			t.Fatal("foreground terminal admission", e)
		}
		if mode == "resize-refresh" {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkPTYNativeTerminalCustody$")
			child.Env = []string{"ANV_SYNTHETIC_TERMINAL_CHILD=resize-receiver"}
			child.Stdin, child.Stdout, child.Stderr = terminal.input, terminal.output, os.Stderr
			if child.Start() != nil {
				t.Fatal("resize client start")
			}
			stop := terminal.refreshResize(child.Process)
			err := child.Wait()
			stop()
			stop()
			if err != nil || terminal.finish() != nil {
				t.Fatal("resize client/restore", err)
			}
			return
		}
		if mode == "regular-job" {
			sid, e := unix.Getsid(0)
			if e != nil || sid == os.Getpid() || unix.Getpgrp() == os.Getpid() {
				t.Fatal("control never exercised non-session-leader job")
			}
		}
		if e := terminalControl(terminal.input, func(fd int) error {
			changed := terminal.state
			changed.Lflag ^= unix.ECHO | unix.ICANON
			return unix.IoctlSetTermios(fd, unix.TCSETS, &changed)
		}); e != nil {
			t.Fatal("native termios change", e)
		}
		if mode == "borrowed-close" {
			os.Stdin.Close()
			os.Stdout.Close()
			foreign, e := os.OpenFile("/dev/null", os.O_RDWR, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer foreign.Close()
		}
		if mode == "owned-close" {
			terminal.input.Close()
			if terminal.finish() == nil || terminal.finish() == nil {
				t.Fatal("first restoration failure not sticky")
			}
			fmt.Fprintln(os.Stderr, "TERMINAL_EXPECT_RESTORE_FAILURE")
			return
		}
		if terminal.finish() != nil || terminal.finish() != nil {
			t.Fatal("restore/idempotence")
		}
		fmt.Fprintln(os.Stderr, "TERMINAL_EXACT_RESTORE")
		return
	}
	for _, mode := range []string{"normal", "nested", "borrowed-close", "owned-close", "no-control", "other-output", "nonblocking", "resize-refresh"} {
		t.Run(mode, func(t *testing.T) {
			_, slave := terminalFixture(t)
			var before *unix.Termios
			if terminalControl(slave, func(fd int) error { var e error; before, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil {
				t.Fatal("parent native state")
			}
			defer terminalControl(slave, func(fd int) error { return unix.IoctlSetTermios(fd, unix.TCSETS, before) })
			child := exec.Command(os.Args[0], "-test.run=^TestWorkPTYNativeTerminalCustody$")
			child.Env = []string{"ANV_SYNTHETIC_TERMINAL_CHILD=" + mode}
			child.Stdin, child.Stdout = slave, slave
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: mode != "no-control", Ctty: 0}
			if mode == "other-output" {
				_, other := terminalFixture(t)
				child.Stdout = other
			}
			var diagnostics bytes.Buffer
			child.Stderr = &diagnostics
			if e := child.Run(); e != nil {
				t.Fatal("native child", e, diagnostics.String())
			}
			var after *unix.Termios
			if terminalControl(slave, func(fd int) error { var e error; after, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil {
				t.Fatal("parent final native state")
			}
			if mode == "owned-close" {
				if reflect.DeepEqual(before, after) || !strings.Contains(diagnostics.String(), "TERMINAL_EXPECT_RESTORE_FAILURE") {
					t.Fatal("restoration failure control was vacuous")
				}
			} else if !reflect.DeepEqual(before, after) {
				t.Fatal("full original termios not restored")
			}
		})
	}
	for _, release := range []string{"", "5.15.0-microsoft-standard-WSL2", "Microsoft", "wsl-custom"} {
		if workPTYKernelSupported(release) {
			t.Fatal("unqualified kernel admitted")
		}
	}
	if !workPTYKernelSupported("6.8.0-ubuntu") {
		t.Fatal("native kernel control refused")
	}
}
