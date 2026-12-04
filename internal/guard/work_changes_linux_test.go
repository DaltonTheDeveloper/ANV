//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReviewedWorkspaceNativeCandidateRead(t *testing.T) {
	base, e := os.MkdirTemp("", "anv-reader-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	fd, e := unix.Open(base, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	root := os.NewFile(uintptr(fd), "synthetic-native-root")
	defer root.Close()
	write := func(relative string, data []byte) {
		t.Helper()
		p := filepath.Join(base, relative)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		if os.Geteuid() == 0 {
			if e := os.Chown(p, 65534, 65534); e != nil {
				t.Fatal(e)
			}
		}
	}
	write("present.txt", []byte("synthetic\n"))
	if os.Geteuid() != 0 {
		if _, present, e := readChangeCandidate(context.Background(), root, "present.txt"); e == nil || present {
			t.Fatal("wrong native owner accepted")
		}
		t.Log("non-root native owner refusal verified; positive UID65534 fixture requires separate root-run acceptance")
		return
	}
	write("empty.txt", nil)
	write("nested/child.txt", []byte("nested\n"))
	for name, want := range map[string]string{"present.txt": "synthetic\n", "empty.txt": "", "nested/child.txt": "nested\n"} {
		b, present, e := readChangeCandidate(context.Background(), root, name)
		if e != nil || !present || string(b) != want {
			t.Fatal("present/empty read", name, e)
		}
	}
	for _, name := range []string{"absent.txt", "absent/child.txt"} {
		if b, present, e := readChangeCandidate(context.Background(), root, name); e != nil || present || b != nil {
			t.Fatal("raw absence", name, e)
		}
	}
	t.Log("native_UID65534_present_empty_absence_verified=true")
	write("hard-target.txt", []byte("linked\n"))
	if e := os.Link(filepath.Join(base, "hard-target.txt"), filepath.Join(base, "hard.txt")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("present.txt", filepath.Join(base, "link.txt")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("absent.txt", filepath.Join(base, "dangling.txt")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("nested", filepath.Join(base, "parent-link")); e != nil {
		t.Fatal(e)
	}
	if e := unix.Mkfifo(filepath.Join(base, "pipe.txt"), 0600); e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("unix", filepath.Join(base, "socket.txt"))
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	for _, name := range []string{"pipe.txt", "socket.txt"} {
		if e := os.Chown(filepath.Join(base, name), 65534, 65534); e != nil {
			t.Fatal(e)
		}
	}
	write("oversize.txt", bytes.Repeat([]byte{'a'}, workFileLimit+1))
	for _, name := range []string{"hard.txt", "link.txt", "dangling.txt", "parent-link/child.txt", "present.txt/child", "pipe.txt", "socket.txt", "nested", "oversize.txt"} {
		t.Run(name, func(t *testing.T) {
			if b, present, e := readChangeCandidate(context.Background(), root, name); e == nil || present || b != nil {
				t.Fatal("type/error became content or absence")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, e := readChangeCandidate(ctx, root, "absent.txt"); e == nil {
		t.Fatal("cancelled lookup became absence")
	}
	if e := root.Close(); e != nil {
		t.Fatal(e)
	}
	if _, _, e := readChangeCandidate(context.Background(), root, "absent.txt"); e == nil {
		t.Fatal("closed root became absence")
	}
}

func TestReviewedWorkspaceNativeNoInheritance(t *testing.T) {
	if mode := os.Getenv("ANV_NATIVE_FD_CHILD"); mode != "" {
		fd, _ := strconv.Atoi(os.Getenv("ANV_NATIVE_FD_NUMBER"))
		var st unix.Stat_t
		readable := false
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Size == int64(len("synthetic-native-handle\n")) {
			data, e := os.ReadFile(fmt.Sprintf("/proc/self/fd/%d", fd))
			readable = e == nil && string(data) == "synthetic-native-handle\n"
		}
		if readable != (mode == "exposed") {
			os.Exit(9)
		}
		fmt.Println("ANV_NATIVE_FD_CONTROL=" + mode)
		os.Exit(0)
	}
	f, e := os.CreateTemp(t.TempDir(), "marker")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString("synthetic-native-handle\n"); e != nil {
		t.Fatal(e)
	}
	if _, e := changesStamp(f); e != nil {
		t.Fatal("held descriptor flags", e)
	}
	for _, mode := range []string{"blocked", "exposed"} {
		c := exec.Command(os.Args[0], "-test.run=^TestReviewedWorkspaceNativeNoInheritance$")
		fd := int(f.Fd())
		if mode == "exposed" {
			c.ExtraFiles = []*os.File{f}
			fd = 3
		}
		c.Env = append(os.Environ(), "ANV_NATIVE_FD_CHILD="+mode, "ANV_NATIVE_FD_NUMBER="+strconv.Itoa(fd))
		b, e := c.CombinedOutput()
		if e != nil || !bytes.Contains(b, []byte("ANV_NATIVE_FD_CONTROL="+mode)) {
			t.Fatal("nonvacuous inheritance control", mode, e, string(b))
		}
	}
}

func TestReviewedWorkspaceNativePIDAndClose(t *testing.T) {
	fd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		t.Fatal("native pidfd prerequisite", e)
	}
	var handles changeHandles
	file := handles.file(fd, "synthetic-own-pidfd")
	if !changesPIDLive(file) {
		t.Fatal("original pidfd positive")
	}
	if e := file.Close(); e != nil {
		t.Fatal(e)
	}
	if changesPIDLive(file) {
		t.Fatal("closed pidfd appears live")
	}
	if handles.close() == nil || handles.close() == nil {
		t.Fatal("close failure lost or not sticky")
	}
	f, e := os.CreateTemp(t.TempDir(), "regular")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if changesPIDLive(f) {
		t.Fatal("ordinary file became live pidfd")
	}
}

func TestReviewedWorkspaceClosedStandardInput(t *testing.T) {
	if os.Getenv("ANV_NATIVE_CLOSED_STDIN") == "1" {
		if e := unix.Close(0); e != nil {
			os.Exit(8)
		}
		_, e := prepareNativeChanges(context.Background(), newDockerClient(""))
		if e == nil || nativeChangesSupported() && !strings.Contains(e.Error(), "open standard descriptors") {
			os.Exit(9)
		}
		fmt.Println("ANV_NATIVE_CLOSED_STDIN=refused-before-daemon")
		os.Exit(0)
	}
	c := exec.Command(os.Args[0], "-test.run=^TestReviewedWorkspaceClosedStandardInput$")
	c.Env = append(os.Environ(), "ANV_NATIVE_CLOSED_STDIN=1")
	b, e := c.CombinedOutput()
	if e != nil || !bytes.Contains(b, []byte("refused-before-daemon")) {
		t.Fatal("closed standard slot became host handle", e, string(b))
	}
}
