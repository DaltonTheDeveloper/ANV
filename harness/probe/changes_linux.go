//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Fixed synthetic negative control, not a product setup helper.
func reviewedMountDenied() int {
	if os.Geteuid() != 65534 || os.Getegid() != 65534 {
		return 70
	}
	const target = "/work/.anv-mount-denial-control"
	if os.Mkdir(target, 0700) != nil {
		return 71
	}
	err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=4096,mode=0700,uid=65534,gid=65534")
	if err == nil {
		if unix.Unmount(target, 0) != nil { // Only the owned synthetic mount.
			return 75
		}
		if os.Remove(target) != nil {
			return 74
		}
		return 72
	}
	if os.Remove(target) != nil {
		return 74
	}
	if err != unix.EPERM {
		return 73
	}
	fmt.Println("ANV_REVIEWED_GUEST_MOUNT_EPERM")
	return 0
}

// The identical metadata probe is also run in a separate host-only synthetic
// ExtraFiles positive. It never opens or prints unknown descriptor contents.
func reviewedUnexpectedFD() bool {
	entries, e := os.ReadDir("/proc/self/fd")
	if e != nil {
		return true
	}
	for _, entry := range entries {
		name := entry.Name()
		target, e := os.Readlink("/proc/self/fd/" + name)
		if e != nil {
			continue
		}
		if name == "0" || name == "1" || name == "2" {
			info, e := os.Stat("/proc/self/fd/" + name)
			if e != nil || info.IsDir() {
				return true
			}
			continue
		}
		if target == "anon_inode:[eventpoll]" || target == "anon_inode:[eventfd]" || target == fmt.Sprintf("/proc/%d/fd", os.Getpid()) {
			continue
		}
		return true
	}
	return false
}

func reviewedChangeProbe(mode string, hostPaths []string) int {
	authority := mode == "finite-cli-authority"
	rejectedCode := 0
	if os.Getuid() != 65534 || os.Getgid() != 65534 || os.Getenv("API_KEY") != "" || os.Getenv("ANV_SYNTHETIC_LEAK") != "" || os.Getenv("HOME") != "/work/.anv-home" || reviewedUnexpectedFD() {
		return 42
	}
	for _, p := range append([]string{"/var/run/docker.sock", "/run/docker.sock", "/root/.ssh", "/owner", "/work/.git", "/work/.env"}, hostPaths...) {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			return 43
		}
	}
	if os.WriteFile("/outside-work", []byte("synthetic"), 0600) == nil {
		return 44
	}
	if strings.HasPrefix(mode, "finite-cli-") {
		mode = strings.TrimPrefix(mode, "finite-cli-")
		var raw [1]byte
		if n, e := os.Stdin.Read(raw[:]); n != 0 || e != io.EOF {
			return 69
		}
		fmt.Println("ANV_REVIEWED_FINITE_STDIN_EOF")
		fmt.Fprintln(os.Stderr, "ANV_REVIEWED_FINITE_STDERR")
		switch mode {
		case "rejected-125":
			rejectedCode = 125
			mode = "full"
		case "rejected-130":
			rejectedCode = 130
			mode = "full"
		case "rejected-255":
			rejectedCode = 255
			mode = "full"
		}
		if mode == "authority" {
			// Fixed public output exceeds the acceptance owner's verified pipe
			// capacity plus consumed prefix. No guest input or host authority.
			payload := "ANV_FINITE_AUTHORITY_PUBLIC_OUTPUT=" + strings.Repeat("A", 16384) + "\n"
			if n, e := os.Stdout.WriteString(payload); e != nil || n != len(payload) {
				return 73
			}
			mode = "full"
		}
	}
	fmt.Println("ANV_REVIEWED_CONFINEMENT_OK")
	fmt.Println("ANV_REVIEWED_MODE=" + mode)
	fmt.Println("ANV_REVIEWED_ARCH=" + runtime.GOARCH)
	if mode == "owner-cancel" {
		for _, stream := range []struct {
			file *os.File
			data string
		}{{os.Stdout, "ANV_FINITE_CANCEL_GUEST_STDOUT\n"}, {os.Stderr, "ANV_FINITE_CANCEL_GUEST_STDERR\n"}} {
			if n, e := stream.file.WriteString(stream.data); e != nil || n != len(stream.data) {
				return 70
			}
		}
		const pending, ready = "anv-finite-ready-pending", "anv-finite-ready"
		const payload = "ANV finite guest writes completed\n"
		f, e := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return 71
		}
		n, writeError := f.WriteString(payload)
		syncError, closeError := f.Sync(), f.Close()
		if writeError != nil || n != len(payload) || syncError != nil || closeError != nil || unix.Renameat2(unix.AT_FDCWD, pending, unix.AT_FDCWD, ready, unix.RENAME_NOREPLACE) != nil {
			return 72
		}
		for {
			time.Sleep(time.Hour) // actual cancellation fixture: no normal completion
		}
	}
	switch mode {
	case "pty-rejected-125":
		rejectedCode, mode = 125, "pty-full"
	case "pty-rejected-130":
		rejectedCode, mode = 130, "pty-full"
	case "pty-rejected-255":
		rejectedCode, mode = 255, "pty-full"
	}
	pty := strings.HasPrefix(mode, "pty-")
	if pty {
		for _, fd := range []int{0, 1, 2} {
			if _, e := unix.IoctlGetTermios(fd, unix.TCGETS); e != nil {
				return 45
			}
		}
	}
	if mode == "full-bg" {
		child := exec.Command("/probe", "reviewed-writer")
		child.Env = os.Environ()
		if child.Start() != nil || child.Process.Release() != nil {
			return 46
		}
	}
	if pty || mode == "full-bg" || mode == "cancel" {
		if pty {
			fmt.Fprintln(os.Stderr, "ANV_REVIEWED_TTY_STDERR")
			interrupts := make(chan os.Signal, 1)
			signal.Notify(interrupts, syscall.SIGINT)
			stop, joined := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(joined)
				for {
					select {
					case <-interrupts:
						fmt.Print("\nANV_REVIEWED_GUEST_INTERRUPT\n")
					case <-stop:
						return
					}
				}
			}()
			defer func() { signal.Stop(interrupts); close(stop); <-joined }()
		}
		fmt.Println("ANV_REVIEWED_READY")
		input := bufio.NewReaderSize(os.Stdin, 128)
		for {
			line, e := input.ReadString('\n')
			if e != nil || len(line) > 64 {
				return 47
			}
			if line == "finish\n" {
				break
			}
			if pty && line == "size\n" {
				size, e := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
				if e != nil {
					return 47
				}
				fmt.Printf("ANV_REVIEWED_SIZE=%d,%d\n", size.Row, size.Col)
			} else {
				return 47
			}
		}
	}
	if pty {
		child := exec.Command("/bin/sh", "-c", "test -t 0 && test -t 1 && printf 'ANV_REVIEWED_TTY_SUBPROCESS\\n'")
		child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
		if child.Run() != nil {
			return 48
		}
	}
	for _, p := range []string{"obsolete.txt", "empty-old.txt"} {
		if os.Remove(p) != nil {
			return 49
		}
	}
	switch mode {
	case "socket-delete", "socket-create", "pty-socket":
		p := "obsolete.txt"
		if mode == "socket-create" {
			p = "new-empty.txt"
		}
		listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
		if e != nil {
			return 50
		}
		listener.SetUnlinkOnClose(false)
		if listener.Close() != nil {
			return 51
		}
	case "fifo":
		if syscall.Mkfifo("obsolete.txt", 0600) != nil {
			return 52
		}
	case "symlink":
		if os.Symlink("greeting.go", "obsolete.txt") != nil {
			return 53
		}
	case "hardlink":
		if os.Link("greeting.go", "obsolete.txt") != nil {
			return 54
		}
	case "parent-link":
		if os.Symlink(".anv-tmp", "nested") != nil {
			return 55
		}
	case "oversize":
		if os.WriteFile("greeting.go", make([]byte, (1<<20)+1), 0600) != nil {
			return 56
		}
	case "binary":
		if os.WriteFile("greeting.go", []byte{0}, 0600) != nil {
			return 57
		}
	case "literal-refs":
		if os.WriteFile(".anv", []byte("API_KEY=literal\n"), 0600) != nil {
			return 58
		}
	case "unapproved-delete":
		if os.Remove("greeting.go") != nil {
			return 59
		}
	case "all-deleted":
		for _, p := range []string{"go.mod", "greeting.go", "greeting_test.go", ".anv"} {
			if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
				return 60
			}
		}
	case "noop":
		if os.WriteFile("obsolete.txt", []byte("old\n"), 0600) != nil || os.WriteFile("empty-old.txt", nil, 0600) != nil {
			return 61
		}
	case "full", "full-bg", "pty-full", "stream-failure", "pty-stream-failure":
		before, e := os.ReadFile("greeting.go")
		if e != nil || !strings.Contains(string(before), `"before"`) {
			return 62
		}
		if os.WriteFile("greeting.go", []byte(strings.ReplaceAll(string(before), `"before"`, `"after"`)), 0600) != nil || os.Mkdir("nested", 0700) != nil || os.WriteFile("nested/note.txt", []byte("nested\n"), 0600) != nil || os.WriteFile("new-empty.txt", nil, 0600) != nil {
			return 63
		}
		created := `package greeting
import("testing";"os")
func TestCreated(t *testing.T){
if Greeting()!="after"{t.Fatal("edit missing")}
for _,p:=range []string{"obsolete.txt","empty-old.txt"}{if _,e:=os.Stat(p);!os.IsNotExist(e){t.Fatal("delete missing")}}
if b,e:=os.ReadFile("nested/note.txt");e!=nil||string(b)!="nested\n"{t.Fatal("nested create missing")}
if s,e:=os.Stat("new-empty.txt");e!=nil||s.Size()!=0{t.Fatal("empty create missing")}
t.Log("ANV_REVIEWED_CREATED_TEST")
}
`
		if os.WriteFile("created_test.go", []byte(created), 0600) != nil {
			return 64
		}
		if authority {
			// Deliberately deterministic synthetic emission. Actual go test still
			// runs; its variable timing text is not forwarded by this closed mode.
			if runWorkspaceTestsOutput(io.Discard, io.Discard, "-v") != nil {
				return 64
			}
			fmt.Println("ANV_FINITE_AUTHORITY_TESTS_PASS")
		} else if runWorkspaceTests("-v") != nil {
			return 64
		}
		if os.Mkdir(".anv-home/unselected-cache", 0700) != nil || os.WriteFile(".anv-home/unselected-cache/binary", []byte{0, 1, 2, 3}, 0600) != nil {
			return 65
		}
	default:
		return 66
	}
	fmt.Println("ANV_REVIEWED_DONE")
	if rejectedCode != 0 {
		return rejectedCode
	}
	if mode == "stream-failure" || mode == "pty-stream-failure" {
		return 7
	}
	return 0
}
