//go:build linux

package remotework

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

func TestRemoteAgentPTYOwnedKernelSession(t *testing.T) {
	if os.Getenv("ANV_TEST_REMOTE_PTY_CHILD") == "1" {
		sid, e := unix.Getsid(0)
		if e != nil || sid != os.Getpid() {
			os.Exit(31)
		}
		for _, fd := range []int{0, 1} {
			ts, e := unix.IoctlGetInt(fd, unix.TIOCGSID)
			pg, pe := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
			if e != nil || pe != nil || ts != sid || pg != unix.Getpgrp() {
				os.Exit(32)
			}
		}
		size, e := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
		if e != nil || size.Row != 24 || size.Col != 80 {
			os.Exit(33)
		}
		if _, e = os.Stdout.Write([]byte("ANV_OWNED_PTY_READY\n")); e != nil {
			os.Exit(34)
		}
		var b [5]byte
		if _, e = io.ReadFull(os.Stdin, b[:]); e != nil || !bytes.Equal(b[:], []byte{'a', 'b', 'c', 3, '\n'}) {
			os.Exit(35)
		}
		size, e = unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
		if e != nil || size.Row != 40 || size.Col != 100 {
			os.Exit(36)
		}
		if _, e = os.Stdout.Write([]byte("ANV_OWNED_PTY_DONE\n")); e != nil {
			os.Exit(37)
		}
		os.Exit(0)
	}
	master, slave, e := openAgentPTY(24, 80)
	if e != nil {
		t.Fatal("owned PTY", e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRemoteAgentPTYOwnedKernelSession$")
	command.Env = []string{"ANV_TEST_REMOTE_PTY_CHILD=1"}
	command.Stdin, command.Stdout, command.Stderr = slave, slave, slave
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if e = command.Start(); e != nil {
		slave.Close()
		unix.Close(master)
		t.Fatal(e)
	}
	joined := false
	defer func() {
		cancel()
		if !joined {
			command.Wait()
		}
		if e := unix.Close(master); e != nil {
			t.Error("master close", e)
		}
	}()
	if e = slave.Close(); e != nil {
		t.Fatal(e)
	}
	var transcript bytes.Buffer
	var b [1024]byte
	for !bytes.Contains(transcript.Bytes(), []byte("ANV_OWNED_PTY_READY\n")) {
		n, e := agentPTYRead(ctx, master, b[:])
		if e != nil {
			t.Fatal("ready", e)
		}
		transcript.Write(b[:n])
	}
	if unix.IoctlSetWinsize(master, unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}) != nil || agentPTYWrite(ctx, master, []byte{'a', 'b', 'c', 3, '\n'}) != nil {
		t.Fatal("owned input/resize")
	}
	for {
		n, e := agentPTYRead(ctx, master, b[:])
		transcript.Write(b[:n])
		if e != nil {
			if e != io.EOF {
				t.Fatal(e)
			}
			break
		}
	}
	e = command.Wait()
	joined = true
	if e != nil || transcript.String() != "ANV_OWNED_PTY_READY\nANV_OWNED_PTY_DONE\n" {
		t.Fatal("child/session/EOF", e, transcript.String())
	}
}

func TestRemoteAgentPTYIndependentFramingPipeCancellation(t *testing.T) {
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	flags := func(f *os.File) int {
		raw, e := f.SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		v := 0
		var fe error
		if raw.Control(func(fd uintptr) { v, fe = unix.FcntlInt(fd, unix.F_GETFL, 0) }) != nil || fe != nil {
			t.Fatal("flags")
		}
		return v
	}
	before := flags(read)
	owned, e := ownAgentPTYPipe(read, unix.O_RDONLY)
	if e != nil {
		t.Fatal(e)
	}
	if flags(read) != before {
		t.Fatal("borrowed flags changed")
	}
	done := make(chan error, 1)
	go func() { var b [1]byte; _, e := owned.file.Read(b[:]); done <- e }()
	if e = owned.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("closed reader success")
		}
	case <-time.After(time.Second):
		t.Fatal("owned read did not join")
	}
	if flags(read) != before {
		t.Fatal("close changed borrowed flags")
	}
	if _, e = write.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e = read.Read(b[:]); e != nil || b[0] != 'x' {
		t.Fatal("borrowed pipe no longer usable", e)
	}
	if os.Geteuid() != 0 {
		if e = ServeAgentPTYChild(context.Background()); !errors.Is(e, Err) {
			t.Fatal("unprivileged child admitted")
		}
	}
}

func TestRemoteAgentPTYOwnedProcessCancellationGrace(t *testing.T) {
	if mode := os.Getenv("ANV_TEST_PTY_GRACE_CHILD"); mode != "" {
		term := make(chan os.Signal, 1)
		if mode == "ignore" {
			signal.Ignore(syscall.SIGTERM)
		} else {
			signal.Notify(term, syscall.SIGTERM)
		}
		os.Stdout.Write([]byte("ANV_GRACE_READY\n"))
		if mode == "ignore" {
			for {
				time.Sleep(time.Second)
			}
		}
		<-term
		os.Stdout.Write([]byte("ANV_GRACE_CLEANUP\n"))
		os.Exit(0)
	}
	for _, mode := range []string{"cleanup", "ignore"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			read, write, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer read.Close()
			command := exec.Command(os.Args[0], "-test.run=^TestRemoteAgentPTYOwnedProcessCancellationGrace$")
			command.Env = []string{"ANV_TEST_PTY_GRACE_CHILD=" + mode, "GORACE=atexit_sleep_ms=0"}
			command.Stdout = write
			command.Stderr = write
			grace := time.Second
			if mode == "ignore" {
				grace = 50 * time.Millisecond
			}
			process, e := startAgentPTYProcess(ctx, command, grace, nil)
			if e != nil {
				write.Close()
				t.Fatal(e)
			}
			joined := false
			defer func() {
				cancel()
				if !joined {
					<-process.wait
				}
				if e := process.close(); e != nil {
					t.Error(e)
				}
			}()
			if e = write.Close(); e != nil {
				t.Fatal(e)
			}
			ready := make([]byte, len("ANV_GRACE_READY\n"))
			if _, e = io.ReadFull(read, ready); e != nil || string(ready) != "ANV_GRACE_READY\n" {
				t.Fatal("owned child ready", e)
			}
			watch, stopWatch := context.WithCancel(context.Background())
			defer stopWatch()
			watchJoined := make(chan struct{})
			go func() { defer close(watchJoined); watchAgentPTYLifetime(watch, process.pidfd, stopWatch) }()
			if watch.Err() != nil {
				t.Fatal("live original process reported terminal")
			}
			started := time.Now()
			cancel()
			select {
			case e = <-process.wait:
				joined = true
			case <-time.After(2 * time.Second):
				t.Fatal("exact child did not join")
			}
			select {
			case <-watch.Done():
			case <-time.After(time.Second):
				t.Fatal("held pidfd terminal did not cancel lifetime")
			}
			<-watchJoined
			raw, re := io.ReadAll(io.LimitReader(read, 1024))
			if re != nil {
				t.Fatal(re)
			}
			if mode == "cleanup" {
				if e != nil || process.forced.Load() || string(raw) != "ANV_GRACE_CLEANUP\n" {
					t.Fatal("grace skipped original cleanup", e, string(raw))
				}
			} else {
				var exit *exec.ExitError
				if !errors.As(e, &exit) || !process.forced.Load() || time.Since(started) < grace || len(raw) != 0 {
					t.Fatal("ignored TERM not exact forced failure", e, string(raw))
				}
			}
		})
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	command := exec.Command(os.Args[0], "unused")
	if p, e := startAgentPTYProcess(canceled, command, time.Millisecond, nil); e == nil || p != nil || command.Process != nil {
		t.Fatal("cancel-before-Start spawned child")
	}
}
