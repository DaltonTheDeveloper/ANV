// Package guard runs a reviewed image with no host mounts or secrets.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

var Err = errors.New("guard refused")
var imageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func dockerPath() string {
	for _, p := range []string{"/usr/bin/docker", "/usr/local/bin/docker"} {
		fi, e := os.Stat(p)
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if ok && st.Uid == 0 {
			return p
		}
	}
	return "/nonexistent/anv-refused-docker"
}

type image struct {
	ID     string `json:"Id"`
	Config struct {
		Env     []string
		Volumes map[string]json.RawMessage
		OnBuild []string
	}
}

func command(ctx context.Context, config string, args ...string) *exec.Cmd {
	a := append([]string{"--config", config, "--host=unix:///var/run/docker.sock"}, args...)
	c := exec.CommandContext(ctx, dockerPath(), a...)
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	return c
}
func validate(ctx context.Context, config, id string) error {
	info, e := command(ctx, config, "info", "--format={{json .SecurityOptions}}").Output()
	var security []string
	if e != nil || json.Unmarshal(info, &security) != nil {
		return Err
	}
	seccomp := false
	for _, s := range security {
		if s == "name=seccomp,profile=builtin" {
			seccomp = true
		}
	}
	if !seccomp {
		return Err
	}
	if !imageID.MatchString(id) {
		return Err
	}
	b, e := command(ctx, config, "image", "inspect", id).Output()
	if e != nil {
		return Err
	}
	var images []image
	if json.Unmarshal(b, &images) != nil || len(images) != 1 || images[0].ID != id {
		return Err
	}
	v := images[0].Config
	if (len(v.Env) != 1 || v.Env[0] != "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin") || len(v.Volumes) != 0 || len(v.OnBuild) != 0 {
		return Err
	}
	return nil
}
func Args(id string, argv []string) ([]string, error) {
	if !imageID.MatchString(id) || len(argv) == 0 || !strings.HasPrefix(argv[0], "/") || strings.ContainsRune(argv[0], 0) {
		return nil, Err
	}
	a := []string{"create", "--network=none", "--env=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "--user=65534:65534", "--cap-drop=ALL", "--security-opt=no-new-privileges=true", "--read-only", "--no-healthcheck", "--ipc=none", "--cgroupns=private", "--pids-limit=64", "--memory=256m", "--cpus=1", "--workdir=/", "--hostname=anv", "--log-driver=none", "--entrypoint=" + argv[0], id}
	return append(a, argv[1:]...), nil
}

// Run has no mount, secret or networking options. Only Docker's canonical PATH
// default is permitted; other image environment or volumes are refused.
func Run(ctx context.Context, id string, argv []string, out, stderr io.Writer) error {
	if runtime.GOOS != "linux" {
		return Err
	}
	args, e := Args(id, argv)
	if e != nil {
		return Err
	}
	config, e := os.MkdirTemp("", "anv-docker-")
	if e != nil {
		return Err
	}
	defer os.RemoveAll(config)
	if e = validate(ctx, config, id); e != nil {
		return Err
	}
	b, e := command(ctx, config, args...).Output()
	if e != nil {
		return Err
	}
	cid := strings.TrimSpace(string(b))
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(cid) {
		return Err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = command(cleanup, config, "rm", "--force", cid).Run()
	}()

	if e = inspect(ctx, config, cid); e != nil {
		return Err
	}
	c := command(ctx, config, "start", "--attach", cid)
	c.Stdout = out
	c.Stderr = stderr
	if c.Run() != nil {
		return Err
	}
	b, e = command(ctx, config, "inspect", "--format={{.State.ExitCode}}", cid).Output()
	if e != nil || strings.TrimSpace(string(b)) != "0" {
		return Err
	}
	return nil
}

// inspect verifies the daemon accepted the restrictions before execution.
func inspect(ctx context.Context, config, id string) error {
	b, e := command(ctx, config, "inspect", id).Output()
	if e != nil {
		return Err
	}
	var v []struct {
		Config struct {
			User       string
			Env        []string
			WorkingDir string
		}
		Mounts     []json.RawMessage
		HostConfig struct {
			Privileged      bool
			ReadonlyRootfs  bool
			NetworkMode     string
			PidMode         string
			IpcMode         string
			UTSMode         string
			CgroupnsMode    string
			CapAdd          []string
			CapDrop         []string
			SecurityOpt     []string
			Binds           []string
			Devices         []json.RawMessage
			DeviceRequests  []json.RawMessage
			PublishAllPorts bool
		}
	}
	if json.Unmarshal(b, &v) != nil || len(v) != 1 {
		return Err
	}
	c := v[0]
	h := c.HostConfig
	if c.Config.User != "65534:65534" || c.Config.WorkingDir != "/" || len(c.Config.Env) != 1 || c.Config.Env[0] != "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" || len(c.Mounts) != 0 || h.Privileged || !h.ReadonlyRootfs || h.NetworkMode != "none" || h.PidMode != "" || h.UTSMode != "" || h.IpcMode != "none" || h.CgroupnsMode != "private" || len(h.CapAdd) != 0 || len(h.CapDrop) != 1 || h.CapDrop[0] != "ALL" || len(h.Binds) != 0 || len(h.Devices) != 0 || len(h.DeviceRequests) != 0 || h.PublishAllPorts {
		return Err
	}
	found := false
	for _, s := range h.SecurityOpt {
		if s == "no-new-privileges=true" || s == "no-new-privileges" {
			found = true
		}
		if strings.Contains(s, "unconfined") {
			return Err
		}
	}
	if !found {
		return Err
	}
	return nil
}
