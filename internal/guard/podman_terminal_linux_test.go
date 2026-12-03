//go:build linux

package guard

// Actual local terminal ownership/cancellation controls, not provider evidence.
import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

func TestPodmanOwnedTerminalNative(t *testing.T) {
	if mode := os.Getenv("ANV_SYNTHETIC_PODMAN_TERMINAL"); mode != "" {
		flags := func(f *os.File) int {
			result := -1
			if terminalControl(f, func(fd int) error { var e error; result, e = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); return e }) != nil {
				t.Fatal("original OFD flags")
			}
			return result
		}
		beforeIn, beforeOut := flags(os.Stdin), flags(os.Stdout)
		if mode == "closed-stderr" {
			os.Stderr.Close()
			terminal, e := preparePodmanTerminal(os.Stdin, os.Stdout)
			if e == nil {
				terminal.finish()
				t.Fatal("closed standard descriptor admitted")
			}
			if _, e := unix.FcntlInt(2, unix.F_GETFD, 0); e != unix.EBADF {
				t.Fatal("refusal rebound the closed standard slot", e)
			}
			return
		}
		terminal, e := preparePodmanTerminal(os.Stdin, os.Stdout)
		if mode == "no-control" {
			if e == nil {
				terminal.finish()
				t.Fatal("noncontrolling terminal admitted")
			}
			return
		}
		if e != nil {
			t.Fatal("independent terminal intake", e)
		}
		defer terminal.finish()
		if _, e := preparePodmanTerminal(os.Stdin, os.Stdout); e == nil {
			t.Fatal("concurrent terminal ownership admitted")
		}
		if flags(os.Stdin) != beforeIn || flags(os.Stdout) != beforeOut {
			t.Fatal("opening owned OFDs changed original flags")
		}
		if strings.HasPrefix(mode, "wire-") {
			podmanTTYWireOwnerControl(t, terminal)
			return
		}
		if mode == "hangup" {
			signal.Ignore(syscall.SIGHUP)
			defer signal.Reset(syscall.SIGHUP)
			if terminal.enterRaw() != nil {
				t.Fatal("hangup raw positive")
			}
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_READY")
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var raw [1]byte
			if _, e := terminal.read(ctx, raw[:]); e == nil {
				t.Fatal("hung-up terminal supplied successful input")
			}
			// Read refusal can precede completion of the kernel's master-close
			// hangup. Witness actual terminal loss before testing restoration.
			for {
				_, e := unix.IoctlGetTermios(terminal.input, unix.TCGETS)
				if ctx.Err() != nil || e != nil && e != unix.EIO {
					fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_HANGUP_EIO_REQUIRED")
					t.Fatal("original owned terminal did not become unavailable", e, ctx.Err())
				}
				if e == unix.EIO {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if terminal.finish() == nil || !terminal.closed {
				fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_HANGUP_RESTORE_REFUSED_REQUIRED")
				t.Fatal("terminal disappearance claimed restored success")
			}
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_JOINED_UNAVAILABLE")
			return
		}
		if mode == "changed-before-raw" {
			changed := terminal.original.state
			changed.Lflag ^= unix.ECHO
			if unix.IoctlSetTermios(terminal.input, unix.TCSETS, &changed) != nil || terminal.enterRaw() == nil || terminal.finish() != nil {
				t.Fatal("pre-raw changed owner state control")
			}
			if terminalControl(os.Stdin, func(fd int) error {
				current, e := unix.IoctlGetTermios(fd, unix.TCGETS)
				if e != nil || *current != changed {
					return Err
				}
				return unix.IoctlSetTermios(fd, unix.TCSETS, &terminal.original.state)
			}) != nil {
				t.Fatal("intake failure overwrote newer owner state")
			}
			return
		}
		if terminal.enterRaw() != nil || terminal.enterRaw() == nil {
			t.Fatal("single explicit raw entry")
		}
		if mode == "io" {
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_READY")
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var received []byte
			for len(received) < len("owner input\n") {
				var data [32]byte
				n, e := terminal.read(ctx, data[:])
				if e != nil {
					t.Fatal("actual native input", e)
				}
				received = append(received, data[:n]...)
			}
			if string(received) != "owner input\n" {
				t.Fatal("native input bytes changed")
			}
			if n, e := terminal.write(ctx, []byte("guest output\n")); e != nil || n != len("guest output\n") {
				t.Fatal("actual native output", n, e)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		var input [8]byte
		_, e = terminal.read(ctx, input[:])
		cancel()
		if !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("blocked terminal input did not cancel", e)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 60*time.Millisecond)
		n, e := terminal.write(ctx, bytes.Repeat([]byte{'x'}, 1<<20))
		cancel()
		if !errors.Is(e, context.DeadlineExceeded) || n >= 1<<20 {
			t.Fatal("undrained terminal output did not cancel", n, e)
		}
		if flags(os.Stdin) != beforeIn || flags(os.Stdout) != beforeOut || terminal.finish() != nil || terminal.finish() != nil {
			t.Fatal("borrowed OFD flags or idempotent restoration")
		}
		fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_JOINED_RESTORED")
		return
	}
	for _, mode := range []string{"io", "no-control", "closed-stderr", "changed-before-raw", "wire-owner", "wire-input-error", "wire-control-cancel", "wire-detach", "wire-detach-eof", "wire-detach-control", "hangup"} {
		t.Run(mode, func(t *testing.T) {
			master, slave := terminalFixture(t)
			if terminalControl(slave, func(fd int) error { return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}) }) != nil {
				t.Fatal("initial owner terminal geometry")
			}
			var before *unix.Termios
			if terminalControl(slave, func(fd int) error { var e error; before, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil {
				t.Fatal("initial termios")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPodmanOwnedTerminalNative$", "-test.count=1")
			child.Env = []string{"ANV_SYNTHETIC_PODMAN_TERMINAL=" + mode}
			child.Stdin, child.Stdout = slave, slave
			child.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: mode != "no-control", Ctty: 0}
			diagnostics, e := child.StderrPipe()
			if e != nil || child.Start() != nil {
				t.Fatal("native child start", e)
			}
			reader := bufio.NewReader(diagnostics)
			stopDrain := func() {}
			var captured bytes.Buffer
			var drainError error
			if mode == "io" || mode == "hangup" || strings.HasPrefix(mode, "wire-") {
				line, e := reader.ReadString('\n')
				if e != nil || line != "ANV_PODMAN_TERMINAL_READY\n" {
					t.Fatal("native child intake", line, e)
				}
				if mode == "hangup" {
					var rawState *unix.Termios
					if terminalControl(slave, func(fd int) error { var e error; rawState, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil || rawState.Lflag&unix.ICANON != 0 {
						t.Fatal("actual raw terminal before hangup")
					}
					if master.Close() != nil {
						t.Fatal("owned master close")
					}
					line, e = reader.ReadString('\n')
					if e != nil || line != "ANV_PODMAN_TERMINAL_JOINED_UNAVAILABLE\n" {
						waitError := child.Wait()
						t.Fatal("joined hangup unavailable control", line, e, waitError)
					}
					if _, e = io.Copy(io.Discard, reader); e != nil {
						t.Fatal("complete protected stderr EOF", e)
					}
					if e = child.Wait(); e != nil {
						t.Fatal("hangup checker failed", e)
					}
					if terminalControl(slave, func(fd int) error {
						_, e := unix.IoctlGetTermios(fd, unix.TCGETS)
						if e != unix.EIO {
							return Err
						}
						return nil
					}) != nil {
						t.Fatal("terminal loss was not observed as native EIO")
					}
					return // no repair or successful-restoration claim
				}
				if strings.HasPrefix(mode, "wire-") {
					deadline := time.Now().Add(2 * time.Second)
					for {
						var state *unix.Termios
						if terminalControl(slave, func(fd int) error { var e error; state, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil {
							t.Fatal("actual raw entry observation")
						}
						if state.Lflag&unix.ICANON == 0 {
							break
						}
						if time.Now().After(deadline) {
							t.Fatal("raw entry did not follow upgrade")
						}
						time.Sleep(time.Millisecond)
					}
					if !strings.HasPrefix(mode, "wire-detach") {
						if terminalControl(master, func(fd int) error { return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 32, Col: 120}) }) != nil {
							t.Fatal("changed actual owner geometry")
						}
					}
				}
				input := []byte("owner input\n")
				if strings.HasPrefix(mode, "wire-detach") {
					input = []byte{0x10, 0x11}
				}
				if _, e := master.Write(input); e != nil {
					t.Fatal("positive native input", e)
				}
				line, e = reader.ReadString('\n')
				if e != nil || line != "ANV_PODMAN_TERMINAL_JOINED_RESTORED\n" {
					t.Fatal("blocked IO cancellation and joined restore", line, e)
				}
				// Only drain AFTER the blocked-write negative has completed.
				// Otherwise the control would never fill the terminal buffer.
				if terminalControl(master, func(fd int) error { return unix.SetNonblock(fd, true) }) != nil {
					t.Fatal("test-owned master nonblocking setup")
				}
				stop, joined := make(chan struct{}), make(chan struct{})
				go func() {
					defer close(joined)
					for {
						select {
						case <-stop:
							return
						default:
						}
						drainError = terminalControl(master, func(fd int) error {
							fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
							if _, e := unix.Poll(fds, 25); e != nil && e != unix.EINTR {
								return e
							}
							if fds[0].Revents&unix.POLLIN != 0 {
								var data [8192]byte
								n, e := unix.Read(fd, data[:])
								if e != nil && e != unix.EAGAIN && e != unix.EINTR || n > 0 && captured.Len()+n > 2<<20 {
									return Err
								}
								if n > 0 {
									captured.Write(data[:n])
								}
							}
							return nil
						})
						if drainError != nil {
							return
						}
					}
				}()
				stopDrain = func() { close(stop); <-joined }
			}
			remaining := new(strings.Builder)
			if _, e := io.Copy(remaining, reader); e != nil {
				t.Fatal("child diagnostics", e)
			}
			waitError := child.Wait()
			stopDrain()
			if waitError != nil || drainError != nil || (mode == "io" || mode == "wire-owner") && !bytes.Contains(captured.Bytes(), []byte("guest output\n")) {
				t.Fatal("native terminal control", waitError, drainError, remaining.String())
			}
			var after *unix.Termios
			if terminalControl(slave, func(fd int) error { var e error; after, e = unix.IoctlGetTermios(fd, unix.TCGETS); return e }) != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("exact original termios not restored")
			}
		})
	}
}
