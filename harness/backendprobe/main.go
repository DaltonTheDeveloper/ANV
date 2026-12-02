//go:build linux

// Synthetic backend qualification only. It receives no real credentials.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "exec-seed":
		b, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if e != nil || len(b) > 4096 || os.WriteFile("/work/exec-picked.txt", b, 0600) != nil {
			os.Exit(3)
		}
	case "exec-test":
		b, e := os.ReadFile("/work/exec-picked.txt")
		if e != nil || string(b) != "synthetic edited\nsynthetic child verified\n" {
			os.Exit(1)
		}
	case "exec-aliases":
		if os.Mkdir("/work/alias-dir", 0700) != nil || os.WriteFile("/work/alias-dir/file.txt", []byte("synthetic alias\n"), 0600) != nil || os.Symlink("alias-dir", "/work/parent-alias") != nil || os.Symlink("exec-picked.txt", "/work/leaf-alias") != nil || os.WriteFile("/work/hard-original.txt", []byte("synthetic hardlink\n"), 0600) != nil || os.Link("/work/hard-original.txt", "/work/hard-alias.txt") != nil {
			os.Exit(3)
		}
	case "exec-io":
		b, e := io.ReadAll(io.LimitReader(os.Stdin, (16<<20)+1))
		if e != nil || len(b) > 16<<20 {
			os.Exit(3)
		}
		cwd, e := os.Getwd()
		if e != nil {
			os.Exit(3)
		}
		env := os.Environ()
		sort.Strings(env)
		h := sha256.Sum256(b)
		json.NewEncoder(os.Stdout).Encode(map[string]any{"uid": os.Getuid(), "gid": os.Getgid(), "cwd": cwd, "env": env, "stdin_bytes": len(b), "stdin_sha256": hex.EncodeToString(h[:])})
		fmt.Fprintln(os.Stderr, "synthetic exec stderr")
		if len(os.Args) > 2 {
			n, e := strconv.Atoi(os.Args[2])
			if e != nil || n < 0 || n > 255 {
				os.Exit(3)
			}
			os.Exit(n)
		}
	case "exec-edit":
		b, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if e != nil || len(b) > 4096 {
			os.Exit(3)
		}
		if os.WriteFile("/work/exec-picked.txt", b, 0600) != nil {
			os.Exit(4)
		}
		if exec.Command("/bin/sh", "-c", "printf 'synthetic child verified\\n' >> /work/exec-picked.txt").Run() != nil {
			os.Exit(5)
		}
		fmt.Fprintln(os.Stdout, "synthetic edit completed")
	case "hold":
		for n := 0; ; n++ {
			if os.WriteFile("/work/counter", []byte(strconv.Itoa(n)), 0600) != nil {
				os.Exit(3)
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "edit":
		if os.WriteFile("/work/picked.txt", []byte("synthetic edited text\n"), 0600) != nil {
			os.Exit(4)
		}
		if exec.Command("/bin/sh", "-c", "printf 'subprocess verified\\n' >> /work/picked.txt").Run() != nil {
			os.Exit(5)
		}
	case "facts":
		env := os.Environ()
		sort.Strings(env)
		status, _ := os.ReadFile("/proc/self/status")
		fields := map[string]string{}
		for _, line := range strings.Split(string(status), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[k] = strings.TrimSpace(v)
			}
		}
		ns := map[string]string{}
		for _, n := range []string{"pid", "mnt", "net", "uts", "ipc", "cgroup"} {
			ns[n], _ = os.Readlink("/proc/self/ns/" + n)
		}
		limits := map[string]string{}
		for _, n := range []string{"memory.max", "pids.max", "cpu.max"} {
			b, _ := os.ReadFile("/sys/fs/cgroup/" + n)
			limits[n] = strings.TrimSpace(string(b))
		}
		rootWritable := os.WriteFile("/control/marker", []byte("synthetic writable control\n"), 0600) == nil
		workWritable := os.WriteFile("/work/write-probe", []byte("synthetic workspace probe\n"), 0600) == nil
		var fs syscall.Statfs_t
		workType, workBytes := int64(0), uint64(0)
		if syscall.Statfs("/work", &fs) == nil {
			workType = int64(fs.Type)
			workBytes = uint64(fs.Blocks) * uint64(fs.Bsize)
		}
		reachable := false
		if len(os.Args) == 3 {
			c, e := net.DialTimeout("tcp", os.Args[2], time.Second)
			reachable = e == nil
			if c != nil {
				c.Close()
			}
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"uid": os.Getuid(), "gid": os.Getgid(), "env": env, "status": fields, "namespaces": ns, "limits": limits, "root_writable": rootWritable, "work_writable": workWritable, "work_fs_type": workType, "work_fs_bytes": workBytes, "control_server_reachable": reachable})
	default:
		os.Exit(2)
	}
}
