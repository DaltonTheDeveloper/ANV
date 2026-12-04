// Package guard runs a reviewed image with no host mounts or secrets.
package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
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
		if securefs.TrustedExecutable(fi) {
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
		Labels  map[string]string
	}
}

func command(ctx context.Context, config string, args ...string) *exec.Cmd {
	// Historical real-fixture tests use this Docker-only helper. Runtime
	// transactions construct their client once and retain that exact client.
	return newDockerClient(config).command(ctx, args...)
}
func validateDockerImage(ctx context.Context, client runtimeClient, id, manifest string) error {
	info, e := client.command(ctx, "info", "--format={{json .SecurityOptions}}").Output()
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
	b, e := client.command(ctx, "image", "inspect", id).Output()
	if e != nil {
		return Err
	}
	var images []image
	if json.Unmarshal(b, &images) != nil || len(images) != 1 || images[0].ID != id {
		return Err
	}
	v := images[0].Config
	if manifest != "" && v.Labels["org.anv.manifest.sha256"] != manifest {
		return Err
	}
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
	return run(ctx, id, argv, nil, "", out, stderr)
}

// Trusted never exposes program output to the agent. Only a current verified
// owner plan may select secret-bearing environment entries; no mounts exist.
func Trusted(ctx context.Context, v approval.Verified, secrets map[string]string) error {
	if !v.Current(time.Now()) {
		return Err
	}
	p := v.Plan()
	ctx, cancel := context.WithDeadline(ctx, time.Unix(p.Expires, 0))
	defer cancel()
	if len(secrets) != len(p.Keys) {
		return Err
	}
	env := make([]string, 0, len(p.Keys))
	for _, k := range p.Keys {
		x, ok := secrets[k]
		if !ok || strings.ContainsAny(x, "\x00\n\r") {
			return Err
		}
		env = append(env, k+"="+x)
	}
	return run(ctx, p.Image, p.Argv, env, p.Manifest, io.Discard, io.Discard)
}
func run(ctx context.Context, id string, argv []string, secrets []string, manifest string, out, stderr io.Writer) (result error) {
	if runtime.GOOS != "linux" {
		return Err
	}
	config, e := os.MkdirTemp("", "anv-docker-")
	if e != nil {
		return Err
	}
	defer os.RemoveAll(config)
	client := newDockerClient(config)
	// V1 trusted execution has implicit Docker authority. A future client
	// cannot reinterpret that approval for a different engine or transport.
	if secrets != nil && client.backendName() != "docker" {
		return Err
	}
	args, e := client.args(id, argv)
	if e != nil {
		return Err
	}
	if e = client.validate(ctx, id, manifest); e != nil {
		return Err
	}
	if len(secrets) > 0 {
		index := 0
		for i, a := range args {
			if a == id {
				index = i
				break
			}
		}
		if index == 0 {
			return Err
		}
		args = append(append(append([]string(nil), args[:index]...), "--env-file=/dev/stdin"), args[index:]...)
	}

	token := make([]byte, 16)
	if _, e = rand.Read(token); e != nil {
		return Err
	}
	transaction := hex.EncodeToString(token)
	containerName := "anv-" + transaction
	var cid string
	index := 0
	for i, a := range args {
		if a == id {
			index = i
			break
		}
	}
	if index == 0 {
		return Err
	}
	args = append(append(append([]string(nil), args[:index]...), "--name="+containerName, "--label=org.anv.run="+transaction), args[index:]...)
	// A predetermined labelled transaction also permits cleanup when create was
	// interrupted after the daemon accepted it but before stdout returned its ID.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ownedID, e := ownedContainer(cleanup, client, containerName, transaction, cid)
		if e != nil {
			result = Err
			return
		}
		if client.command(cleanup, "rm", "--force", ownedID).Run() != nil {
			result = Err
		}
	}()
	create := client.command(ctx, args...)
	if len(secrets) > 0 {
		create.Stdin = strings.NewReader(strings.Join(secrets, "\n") + "\n")
	}
	b, e := create.Output()
	if e != nil {
		return Err
	}
	createdID := strings.TrimSpace(string(b))
	if !regexpContainerID(createdID) {
		return Err
	}
	cid = createdID

	if e = client.inspect(ctx, cid, secrets, "", ""); e != nil {
		return Err
	}
	c := client.command(ctx, "start", "--attach", cid)
	c.Stdout = out
	c.Stderr = stderr
	if c.Run() != nil {
		return Err
	}
	b, e = client.command(ctx, "inspect", "--format={{.State.ExitCode}}", cid).Output()
	if e != nil || strings.TrimSpace(string(b)) != "0" {
		return Err
	}
	return nil
}

// inspect verifies the daemon accepted the restrictions before execution.
func inspectDockerProfile(ctx context.Context, client runtimeClient, id string, secrets []string, workspaceVolume, workspacePath string) error {
	b, e := client.command(ctx, "inspect", id).Output()
	if e != nil {
		return Err
	}
	return validateDockerInspection(b, secrets, workspaceVolume, workspacePath)
}

func validateDockerInspection(b []byte, secrets []string, workspaceVolume, workspacePath string) error {
	return validateDockerInspectionPolicy(b, secrets, workspaceVolume, workspacePath, nil)
}

// Offline callers always select nil. An online policy is constructed only by
// the explicit online transaction and validates a different network/tmpfs shape.
func validateDockerInspectionPolicy(b []byte, secrets []string, workspaceVolume, workspacePath string, online *onlineInspectionPolicy) error {
	var v []struct {
		Config struct {
			User       string
			Env        []string
			WorkingDir string
		}
		Mounts []struct {
			Name        string
			Driver      string
			Type        string
			Source      string
			Destination string
			RW          bool
		}
		HostConfig struct {
			Mounts []struct {
				Type          string
				Source        string
				Target        string
				ReadOnly      bool
				VolumeOptions struct{ NoCopy bool }
			}
			Tmpfs           map[string]string
			Privileged      *bool
			ReadonlyRootfs  bool
			NetworkMode     string
			PidMode         *string
			IpcMode         string
			UTSMode         *string
			CgroupnsMode    string
			CapAdd          []string
			CapDrop         []string
			SecurityOpt     []string
			Binds           []string
			Devices         []json.RawMessage
			DeviceRequests  []json.RawMessage
			PublishAllPorts *bool
			Memory          *int64
			NanoCpus        *int64
			PidsLimit       *int64
		}
	}
	if json.Unmarshal(b, &v) != nil || len(v) != 1 {
		return Err
	}
	c := v[0]
	h := c.HostConfig
	expectedNetwork := "none"
	if online != nil {
		if online.validate(b) != nil || workspaceVolume == "" {
			return Err
		}
		expectedNetwork = online.network
		if len(h.Tmpfs) != 1 || h.Tmpfs[onlineAuthMount] != onlineAuthOptions {
			return Err
		}
		// Engine versions may expose tmpfs only in HostConfig.Tmpfs or also
		// as a Mounts row. In either schema only this exact extra mount exists.
		if len(c.Mounts) == 2 {
			for i, m := range c.Mounts {
				if m.Type == "tmpfs" && m.Destination == onlineAuthMount && m.Name == "" && m.Source == "" && m.Driver == "" && m.RW {
					c.Mounts = append(c.Mounts[:i:i], c.Mounts[i+1:]...)
					break
				}
			}
		}
	}
	if h.Privileged == nil || *h.Privileged || h.PublishAllPorts == nil || *h.PublishAllPorts || h.PidMode == nil || *h.PidMode != "" || h.UTSMode == nil || *h.UTSMode != "" || h.Memory == nil || *h.Memory != 268435456 || h.NanoCpus == nil || *h.NanoCpus != 1000000000 || h.PidsLimit == nil || *h.PidsLimit != 64 {
		return Err
	}
	expected := append([]string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}, secrets...)
	workdir := "/"
	if workspaceVolume != "" {
		expected = append(expected, workHome, workTemp)
		workdir = "/work"
		if online == nil && len(h.Tmpfs) != 0 || len(h.Mounts) != 1 || len(c.Mounts) != 1 {
			return Err
		}
		request := h.Mounts[0]
		m := c.Mounts[0]
		if request.Type != "volume" || request.Source != workspaceVolume || request.Target != "/work" || request.ReadOnly || !request.VolumeOptions.NoCopy || m.Type != "volume" || m.Name != workspaceVolume || m.Driver != "local" || m.Source != workspacePath || m.Destination != "/work" || !m.RW {
			return Err
		}
	} else if len(h.Tmpfs) != 0 || len(h.Mounts) != 0 || len(c.Mounts) != 0 {
		return Err
	}
	sort.Strings(expected)
	sort.Strings(c.Config.Env)
	actualJSON, _ := json.Marshal(c.Config.Env)
	expectedJSON, _ := json.Marshal(expected)
	if c.Config.User != "65534:65534" || c.Config.WorkingDir != workdir || !bytes.Equal(actualJSON, expectedJSON) || !h.ReadonlyRootfs || h.NetworkMode != expectedNetwork || h.IpcMode != "none" || h.CgroupnsMode != "private" || len(h.CapAdd) != 0 || len(h.CapDrop) != 1 || h.CapDrop[0] != "ALL" || len(h.Binds) != 0 || len(h.Devices) != 0 || len(h.DeviceRequests) != 0 {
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
