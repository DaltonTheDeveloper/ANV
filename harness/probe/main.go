// Synthetic Linux acceptance probe. Never use real credentials.
package main

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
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
