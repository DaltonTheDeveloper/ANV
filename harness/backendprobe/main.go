//go:build linux

// Synthetic backend qualification only. It receives no real credentials.
package main

import (
	"encoding/json"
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
