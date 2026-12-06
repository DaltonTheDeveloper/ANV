//go:build linux

package main

// Synthetic native terminal acceptance only. This is not an agent integration.
import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func ptyWorkspaceProbe() int {
	if _, e := unix.IoctlGetTermios(0, unix.TCGETS); e != nil {
		return 20
	}
	if _, e := unix.IoctlGetTermios(1, unix.TCGETS); e != nil {
		return 21
	}
	if _, e := unix.IoctlGetTermios(2, unix.TCGETS); e != nil {
		return 32
	}
	if os.Getuid() != 65534 || os.Getenv("API_KEY") != "" || os.Getenv("ANV_SYNTHETIC_LEAK") != "" || os.Getenv("HOME") != "/work/.anv-home" {
		return 22
	}
	for _, p := range []string{"/work/.env", "/work/.git", "/var/run/docker.sock", "/owner"} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			return 23
		}
	}
	if os.WriteFile("/outside-work", []byte("synthetic"), 0600) == nil {
		return 24
	}
	status, e := os.ReadFile("/proc/self/status")
	if e != nil || !strings.Contains(string(status), "CapEff:\t0000000000000000") || !strings.Contains(string(status), "NoNewPrivs:\t1") {
		return 25
	}
	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, syscall.SIGINT)
	defer signal.Stop(interrupts)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-interrupts:
				fmt.Println("ANV_PTY_GUEST_INTERRUPT")
			case <-done:
				return
			}
		}
	}()
	fmt.Println("ANV_PTY_READY")
	fmt.Println("ANV_PTY_ARCH=" + runtime.GOARCH)
	fmt.Fprintln(os.Stderr, "ANV_PTY_GUEST_STDERR")
	input := bufio.NewReaderSize(os.Stdin, 128)
	for {
		line, e := input.ReadSlice('\n')
		if e != nil || len(line) > 64 {
			return 26
		}
		switch strings.TrimSpace(string(line)) {
		case "size":
			size, e := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
			if e != nil {
				return 27
			}
			fmt.Printf("ANV_PTY_SIZE=%d,%d\n", size.Row, size.Col)
		case "edit":
			child := exec.Command("/bin/sh", "-c", "test -t 0 && test -t 1 && printf 'ANV_PTY_SUBPROCESS\\n'")
			child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
			if child.Run() != nil {
				return 28
			}
			before, e := os.ReadFile("greeting.go")
			if e != nil || !strings.Contains(string(before), `"before"`) {
				return 29
			}
			if os.WriteFile("greeting.go", []byte(strings.ReplaceAll(string(before), `"before"`, `"after"`)), 0600) != nil || runWorkspaceTests() != nil {
				return 30
			}
			fmt.Println("ANV_PTY_EDIT_TEST_DONE")
			return 0
		case "prepare-detach":
			if os.WriteFile("greeting.go", []byte("package greeting\n\nfunc Greeting() string { return \"detached\" }\n"), 0600) != nil {
				return 33
			}
			fmt.Println("ANV_PTY_LIVE_BEFORE_DETACH")
			// Deliberately ignore stdin EOF: this process stays live until the
			// workspace is frozen and explicitly cleaned after client detach.
			for {
				time.Sleep(time.Second)
			}
		case "fail":
			return 1
		default:
			return 31
		}
	}
}
