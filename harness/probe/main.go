//go:build linux

//go:debug containermaxprocs=0

// Synthetic Linux acceptance probe. Never use real credentials.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func main() {
	// Synthetic fixture only: keep its runtime within one CPU without retaining
	// a runtime-created cpu.max FD that would obscure the inheritance probe.
	runtime.GOMAXPROCS(1)
	if len(os.Args) == 2 && os.Args[1] == "reviewed-mount-denied" {
		os.Exit(reviewedMountDenied())
	}
	if len(os.Args) == 2 && os.Args[1] == "reviewed-fd-control" {
		if reviewedUnexpectedFD() {
			fmt.Println("ANV_REVIEWED_FD_POSITIVE")
			return
		}
		os.Exit(40)
	}
	if len(os.Args) == 2 && os.Args[1] == "reviewed-writer" {
		for counter := 0; ; counter++ {
			if os.WriteFile("/work/.anv-tmp/counter-next", []byte(fmt.Sprint(counter)), 0600) != nil || os.Rename("/work/.anv-tmp/counter-next", "/work/.anv-tmp/counter") != nil {
				os.Exit(41)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	if len(os.Args) >= 3 && os.Args[1] == "reviewed-change" {
		os.Exit(reviewedChangeProbe(os.Args[2], os.Args[3:]))
	}
	if len(os.Args) == 2 && os.Args[1] == "work-pty" {
		os.Exit(ptyWorkspaceProbe())
	}

	if len(os.Args) == 3 && os.Args[1] == "reachable" {
		c, e := net.DialTimeout("tcp", os.Args[2], 3*time.Second)
		if e != nil {
			os.Exit(1)
		}
		c.Close()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "work-test" {
		if runWorkspaceTests() != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "work-edit" {
		prompt, e := io.ReadAll(os.Stdin)
		if e != nil || string(prompt) != "change greeting\n" {
			os.Exit(2)
		}
		if os.Getuid() != 65534 || os.Getenv("ANV_SYNTHETIC_LEAK") != "" || os.Getenv("HOME") != "/work/.anv-home" {
			os.Exit(3)
		}
		if e = os.WriteFile("/outside-work", []byte("synthetic"), 0600); e == nil {
			os.Exit(4)
		}
		for _, p := range []string{"/owner", "/workspace/.git", "/root/.ssh", "/var/run/docker.sock"} {
			if _, e = os.Stat(p); !os.IsNotExist(e) {
				os.Exit(5)
			}
		}
		var fs syscall.Statfs_t
		if syscall.Statfs("/work", &fs) != nil || fs.Type != 0x01021994 || uint64(fs.Blocks)*uint64(fs.Bsize) > 134217728 {
			os.Exit(14)
		}
		if len(os.Args) < 3 {
			os.Exit(9)
		}
		c, e := net.DialTimeout("tcp", os.Args[2], 3*time.Second)
		if c != nil {
			c.Close()
		}
		if e == nil {
			os.Exit(10)
		}
		for _, p := range append([]string{"/work/.env", "/work/.git"}, os.Args[3:]...) {
			if _, e = os.Stat(p); !os.IsNotExist(e) {
				os.Exit(11)
			}
		}
		status, _ := os.ReadFile("/proc/self/status")
		if !strings.Contains(string(status), "CapEff:\t0000000000000000") || !strings.Contains(string(status), "NoNewPrivs:\t1") {
			os.Exit(12)
		}
		if os.Getenv("API_KEY") != "" {
			os.Exit(13)
		}
		before, e := os.ReadFile("greeting.go")
		if e != nil || !strings.Contains(string(before), `"before"`) {
			os.Exit(6)
		}
		if e = os.WriteFile("greeting.go", []byte(strings.ReplaceAll(string(before), `"before"`, `"after"`)), 0600); e != nil {
			os.Exit(7)
		}
		if runWorkspaceTests() != nil {
			os.Exit(8)
		}
		fmt.Println("agent edited and tested reviewed source")
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "work-link" {
		os.Remove("greeting.go")
		if os.Symlink("/probe", "greeting.go") != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "work-oversize" {
		if os.WriteFile("greeting.go", make([]byte, 2<<20), 0600) != nil {
			os.Exit(1)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "namespaces" {
		for _, name := range []string{"pid", "mnt", "net", "uts", "ipc", "cgroup"} {
			value, e := os.Readlink("/proc/self/ns/" + name)
			if e != nil {
				os.Exit(1)
			}
			fmt.Println(name + "=" + value)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "hang" {
		fmt.Println("started")
		time.Sleep(10 * time.Minute)
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "trusted" {
		if len(os.Args) != 3 {
			os.Exit(1)
		}
		c, e := net.DialTimeout("tcp", os.Args[2], 3*time.Second)
		if c != nil {
			c.Close()
		}
		if e == nil {
			os.Exit(1)
		}
		if os.Getenv("API_KEY") != "synthetic-selected" || os.Getenv("OTHER") != "" || os.Getuid() == 0 {
			os.Exit(1)
		}
		if e := os.WriteFile("/trusted-write", []byte("synthetic"), 0600); e == nil {
			os.Exit(1)
		}
		for _, p := range []string{"/var/run/docker.sock", "/owner", "/workspace/.git"} {
			if _, e := os.Stat(p); !os.IsNotExist(e) {
				os.Exit(1)
			}
		}
		fmt.Println("synthetic-selected")
		fmt.Fprintln(os.Stderr, "synthetic-selected")
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "server" {
		l, e := net.Listen("tcp", ":8080")
		if e != nil {
			os.Exit(1)
		}
		for {
			c, e := l.Accept()
			if e != nil {
				os.Exit(1)
			}
			c.Close()
		}
	}
	if len(os.Args) != 3 {
		os.Exit(1)
	}
	control := len(os.Args) > 1 && os.Args[1] == "control"
	ok := true
	check := func(name string, pass bool) {
		fmt.Printf("%s=%t\n", name, pass)
		if !pass {
			ok = false
		}
	}
	check("uid", (os.Getuid() == 0) == control)
	_, e := os.Stat("/synthetic-host-marker")
	check("host-file", (e == nil) == control)
	check("project-env", (os.Getenv("ANV_SYNTHETIC_LEAK") == "synthetic-only") == control)
	e = os.WriteFile("/probe-write", []byte("synthetic"), 0600)
	check("root-write", (e == nil) == control)
	status, _ := os.ReadFile("/proc/self/status")
	if !control {
		check("caps", strings.Contains(string(status), "CapEff:\t0000000000000000"))
		check("no-new-privileges", strings.Contains(string(status), "NoNewPrivs:\t1"))
	}
	if !control {
		for _, p := range []string{"/var/run/docker.sock", "/run/codex-docker/docker.sock", "/root/.ssh", "/workspace/.git"} {
			_, e = os.Stat(p)
			check("absent:"+p, os.IsNotExist(e))
		}
	}
	c, e := net.DialTimeout("tcp", os.Args[2], 3*time.Second)
	if c != nil {
		c.Close()
	}
	check("network", (e == nil) == control)
	if !ok {
		os.Exit(1)
	}
}

func runWorkspaceTests(extra ...string) error {
	return runWorkspaceTestsOutput(os.Stdout, os.Stderr, extra...)
}

func runWorkspaceTestsOutput(stdout, stderr io.Writer, extra ...string) error {
	args := append([]string{"test", "-p=1"}, extra...)
	args = append(args, "./...")
	c := exec.Command("/opt/go/bin/go", args...)
	// Keep the public cold-cache compiler fixture within the existing sandbox
	// budget; do not enlarge resource limits to make an acceptance test pass.
	c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOMAXPROCS=1", "GOMEMLIMIT=96MiB", "GOGC=25")
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}
