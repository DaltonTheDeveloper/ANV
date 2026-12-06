//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

type applicationSession struct {
	mu                       sync.Mutex
	ctx                      context.Context
	cancel                   context.CancelFunc
	request                  aa.BootstrapRequest
	native                   *nativeChangesSession
	client                   runtimeClient
	state                    *os.Root
	cid, tx, image, manifest string
	cgroupRoot               *os.File
	cgroupRootStamp          nativeDirIdentity
	cgroupRootMount          uint64
	input                    *os.File
	output                   *os.File
	stderr                   *os.File
	command                  *exec.Cmd
	wait                     chan error
	stderrDone               chan error
	stopped                  chan struct{}
	stop                     func() bool
	used, closed, finished   bool
	failure                  atomic.Pointer[string]
}

func (s *applicationSession) noteFailure(code string) {
	if s == nil {
		return
	}
	code = closedApplicationFailure(code)
	s.failure.CompareAndSwap(nil, &code)
}
func (s *applicationSession) failed(code string) bool { s.noteFailure(code); return false }
func (s *applicationSession) failureCode(fallback string) string {
	if p := s.failure.Load(); p != nil {
		return *p
	}
	return closedApplicationFailure(fallback)
}
func (s *applicationSession) applicationFailureCode() string { return s.failureCode("unavailable") }

func applicationWrite(r *os.Root, name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) > aa.PublicLimit {
		return Err
	}
	f, e := securefs.OpenRootFile(r, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return Err
	}
	n, we := f.Write(raw)
	sy := f.Sync()
	ce := f.Close()
	if we != nil || n != len(raw) || sy != nil || ce != nil || securefs.SyncDirectory(r) != nil {
		return Err
	}
	return nil
}

func applicationImage(ctx context.Context, c runtimeClient, image, manifest string) (err error) {
	stage := "image-policy"
	defer func() {
		if err != nil {
			err = applicationFailureAt(stage, err)
		}
	}()
	if c.validate(ctx, image, manifest) != nil {
		return Err
	}
	stage = "image-inspect-read"
	raw, e := dockerOutput(ctx, c, "image", "inspect", image)
	if e != nil {
		return Err
	}
	stage = "image-shape"
	var a []struct {
		ID     string `json:"Id"`
		Config struct {
			Entrypoint, Cmd  []string
			User, WorkingDir string
		}
	}
	if json.Unmarshal(raw, &a) != nil || len(a) != 1 || a[0].ID != image || len(a[0].Config.Entrypoint) != 0 || len(a[0].Config.Cmd) != 0 || a[0].Config.User != "65534:65534" || a[0].Config.WorkingDir != "/" {
		return Err
	}
	return nil
}

func applicationArgs(image, nonce string) ([]string, error) {
	if !aa.Nonce(nonce) {
		return nil, Err
	}
	args, e := Args(image, []string{aa.BootstrapPath})
	if e != nil {
		return nil, Err
	}
	return append(args[:len(args)-1], append([]string{"--pull=never", "--interactive", "--attach=stdin", "--attach=stdout", "--attach=stderr", "--name=anv-application-" + nonce, "--label=org.anv.application=" + nonce}, args[len(args)-1:]...)...), nil
}

func applicationInspect(raw []byte, cid, tx, image, manifest string, running bool) (pid int, err error) {
	stage := "inspect-base"
	defer func() {
		if err != nil {
			err = applicationFailureAt(stage, err)
		}
	}()
	if _, e := podmanJSON(raw); e != nil || validateDockerInspection(raw, nil, "", "") != nil {
		return 0, Err
	}
	object := podmanOne(raw)
	config := podmanObject(object["Config"])
	host := podmanObject(object["HostConfig"])
	state := podmanObject(object["State"])
	stage = "inspect-attach"
	if !podmanFields(config, map[string]any{"OpenStdin": true, "StdinOnce": true, "AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": false}) || !podmanFields(state, map[string]any{"Running": running, "Paused": false, "Restarting": false, "Dead": false, "OOMKilled": false, "Error": ""}) || !podmanFields(host, map[string]any{"AutoRemove": false}) {
		return 0, Err
	}
	stage = "inspect-status"
	status, ok := state["Status"].(string)
	if !ok || running && status != "running" || !running && status != "created" && status != "exited" {
		return 0, Err
	}
	stage = "inspect-code"
	if _, ok := state["ExitCode"].(json.Number); !ok {
		return 0, Err
	}
	stage = "inspect-schema"
	var a []struct {
		ID, Name, Image, Path string
		Args                  []string
		Config                struct {
			Image                                                              string
			Entrypoint, Cmd                                                    []string
			Labels                                                             map[string]string
			OpenStdin, StdinOnce, AttachStdin, AttachStdout, AttachStderr, Tty bool
		}
		HostConfig struct {
			AutoRemove bool
			LogConfig  struct {
				Type   string
				Config map[string]string
			}
			ExtraHosts, Dns, DnsOptions, DnsSearch []string
			PortBindings                           map[string]json.RawMessage
		}
		State struct {
			Running, Paused, Restarting, Dead, OOMKilled bool
			Pid, ExitCode                                int
			Error                                        string
		}
	}
	if json.Unmarshal(raw, &a) != nil || len(a) != 1 {
		return 0, Err
	}
	stage = "inspect-policy"
	c := a[0]
	if c.ID != cid || c.Name != "/anv-application-"+tx || c.Image != image || c.Path != aa.BootstrapPath || len(c.Args) != 0 || c.Config.Image != image || len(c.Config.Entrypoint) != 1 || c.Config.Entrypoint[0] != aa.BootstrapPath || len(c.Config.Cmd) != 0 || len(c.Config.Labels) != 2 || c.Config.Labels["org.anv.manifest.sha256"] != manifest || c.Config.Labels["org.anv.application"] != tx || !c.Config.OpenStdin || !c.Config.StdinOnce || !c.Config.AttachStdin || !c.Config.AttachStdout || !c.Config.AttachStderr || c.Config.Tty || c.HostConfig.AutoRemove || c.HostConfig.LogConfig.Type != "none" || len(c.HostConfig.LogConfig.Config) != 0 || len(c.HostConfig.ExtraHosts) != 0 || len(c.HostConfig.Dns) != 0 || len(c.HostConfig.DnsOptions) != 0 || len(c.HostConfig.DnsSearch) != 0 || len(c.HostConfig.PortBindings) != 0 || c.State.Paused || c.State.Restarting || c.State.Dead || c.State.OOMKilled || c.State.Error != "" || c.State.Running != running {
		return 0, Err
	}
	stage = "inspect-pid"
	if running {
		if c.State.Pid <= 1 {
			return 0, Err
		}
		return c.State.Pid, nil
	}
	if c.State.Pid != 0 || c.State.ExitCode < 0 || c.State.ExitCode > 255 {
		return 0, Err
	}
	return c.State.ExitCode, nil
}

func prepareApplication(parent context.Context, state string, v aa.Verified, nonce string) (_ ApplicationSession, err error) {
	stage := "guard-entry"
	var observed *applicationSession
	defer func() {
		if err != nil {
			if observed != nil {
				stage = observed.failureCode(stage)
			}
			err = applicationFailureAt(stage, err)
		}
	}()
	if parent == nil || parent.Err() != nil || CheckOnlineOwnerPlatform() != nil || !v.Current(time.Now()) || !aa.Nonce(nonce) {
		return nil, Err
	}
	stage = "bootstrap-request"
	request, e := aa.Bootstrap(v, nonce)
	if e != nil {
		return nil, Err
	}
	ctx, cancel := context.WithDeadline(parent, time.Unix(request.ExpiresUnix, 0))
	s := &applicationSession{ctx: ctx, cancel: cancel, request: request, tx: nonce, image: v.Plan().Image, manifest: v.Plan().ManifestSHA256}
	observed = s
	keep := false
	defer func() {
		if err != nil {
			s.noteFailure(stage)
		}
		if !keep {
			s.Close()
		}
	}()
	stage = "state-root"
	s.state, e = os.OpenRoot(state)
	if e != nil || !securefs.PrivateRoot(s.state) {
		return nil, Err
	}
	stage = "docker-config"
	config := state + "/docker-config"
	if securefs.MkdirPrivate(config) != nil {
		return nil, Err
	}
	s.client = newDockerClient(config)
	stage = "native-session"
	s.native, e = prepareNativeChanges(ctx, s.client)
	if e != nil {
		return nil, Err
	}
	stage = "image-policy"
	if e = applicationImage(ctx, s.client, s.image, v.Plan().ManifestSHA256); e != nil {
		return nil, e
	}
	stage = "begin-journal"
	if applicationWrite(s.state, "application-begin.json", struct{ Kind, Transaction, Receipt, Image, RequestSHA256 string }{"anv-application-begin-1", nonce, v.Receipt(), s.image, v.RequestSHA256()}) != nil {
		return nil, Err
	}
	stage = "create-arguments"
	args, e := applicationArgs(s.image, nonce)
	if e != nil {
		return nil, Err
	}
	// All attach flags are supplied at create so StdinOnce is effective: the
	// single attached client's input close is a real container stdin EOF.
	stage = "container-create"
	raw, e := dockerOutput(ctx, s.client, args...)
	if e != nil {
		return nil, Err
	}
	stage = "container-id"
	s.cid, e = onlineTrimID(raw)
	if e != nil {
		return nil, Err
	}
	stage = "created-inspect-read"
	raw, e = dockerOutput(ctx, s.client, "inspect", s.cid)
	if e != nil {
		return nil, Err
	}
	// Before Start the same exact fixed container must exist and be unstarted.
	stage = "created-inspect-policy"
	if _, e = applicationInspect(raw, s.cid, s.tx, s.image, s.manifest, false); e != nil {
		return nil, e
	}
	stage = "created-journal"
	if applicationWrite(s.state, "application-created.json", struct {
		ContainerID string `json:"container_id"`
	}{s.cid}) != nil || s.native.daemonCurrent(ctx) != nil {
		return nil, Err
	}
	stage = "input-pipe"
	ir, iw, e := os.Pipe()
	if e != nil {
		return nil, Err
	}
	s.input = iw
	stage = "output-pipe"
	or, ow, e := os.Pipe()
	if e != nil {
		ir.Close()
		return nil, Err
	}
	s.output = or
	stage = "stderr-pipe"
	er, ew, e := os.Pipe()
	if e != nil {
		ir.Close()
		ow.Close()
		return nil, Err
	}
	s.stderr = er
	s.command = s.client.command(ctx, "start", "--attach", "--interactive", s.cid)
	s.command.Stdin, s.command.Stdout, s.command.Stderr = ir, ow, ew
	stage = "start-client"
	if s.command.Start() != nil {
		ir.Close()
		ow.Close()
		ew.Close()
		return nil, Err
	}
	stage = "copied-pipe-close"
	ie, oe, ee := ir.Close(), ow.Close(), ew.Close()
	s.wait = make(chan error, 1)
	go func() { s.wait <- s.command.Wait() }()
	s.stderrDone = make(chan error, 1)
	go func() {
		var b [1]byte
		n, e := er.Read(b[:])
		if n != 0 || e != io.EOF {
			s.cancel()
			s.stderrDone <- Err
			return
		}
		s.stderrDone <- nil
	}()
	s.stopped = make(chan struct{})
	s.stop = context.AfterFunc(ctx, func() { defer close(s.stopped); iw.Close(); or.Close(); er.Close() })
	if ie != nil || oe != nil || ee != nil {
		return nil, Err
	}
	stage = "bootstrap-request-write"
	if aa.WriteFrame(s.input, aa.PublicLimit, s.request) != nil {
		return nil, Err
	}
	stage = "bootstrap-ready-frame"
	var ready aa.BootstrapReady
	if aa.ReadFrame(s.output, aa.PublicLimit, &ready) != nil {
		return nil, Err
	}
	stage = "bootstrap-ready-binding"
	if !ready.Matches(s.request) {
		return nil, Err
	}
	if e = s.capture(ctx); e != nil {
		return nil, e
	}
	if !s.Current(ctx) {
		return nil, Err
	}
	stage = "ready-journal"
	if applicationWrite(s.state, "application-ready.json", ready) != nil {
		return nil, Err
	}
	keep = true
	return s, nil
}

func (s *applicationSession) Bootstrap() aa.BootstrapRequest {
	r := s.request
	r.Argv = append([]string(nil), r.Argv...)
	r.Names = append([]string(nil), r.Names...)
	return r
}

func (s *applicationSession) capture(ctx context.Context) (err error) {
	stage := "capture-inspect"
	defer func() {
		if err != nil {
			s.noteFailure(stage)
			err = applicationFailureAt(s.failureCode(stage), err)
		}
	}()
	n := s.native
	raw, e := dockerOutput(ctx, s.client, "inspect", s.cid)
	pid, pe := applicationInspect(raw, s.cid, s.tx, s.image, s.manifest, true)
	if e != nil || pe != nil || n.daemonCurrent(ctx) != nil {
		return Err
	}
	n.cid, n.transaction, n.image, n.initPID = s.cid, s.tx, s.image, pid
	stage = "capture-init-root"
	n.init, e = kernelRoot(fmt.Sprintf("/proc/%d", pid), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	n.handles.roots = append(n.handles.roots, n.init)
	stage = "capture-init-birth"
	n.initBirth, e = kernelBirth(n.init, pid)
	if e != nil {
		return Err
	}
	stage = "capture-init-pidfd"
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return Err
	}
	n.initPIDFD = n.handles.file(fd, "anv-application-init")
	stage = "capture-cgroup-path"
	cg, e := kernelRead(n.init, "cgroup", 4096)
	n.cgroup, pe = dockerChangesCgroup(cg, s.cid)
	if e != nil || pe != nil {
		return Err
	}
	stage = "capture-cgroup-root"
	fd, e = unix.Open("/sys/fs/cgroup", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return Err
	}
	s.cgroupRoot = n.handles.file(fd, "anv-application-cgroup-root")
	stage = "capture-cgroup-root-stamp"
	s.cgroupRootStamp, e = changesStamp(s.cgroupRoot)
	if e != nil || !s.cgroupRootStamp.approved(false) {
		return Err
	}
	stage = "capture-cgroup-root-mount"
	s.cgroupRootMount, e = retirementFSMount(s.cgroupRoot, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	stage = "capture-domain-root"
	n.group, e = kernelRoot("/sys/fs/cgroup"+n.cgroup, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	n.handles.roots = append(n.handles.roots, n.group)
	stage = "capture-domain-file"
	n.groupFile, e = n.group.Open(".")
	if e != nil {
		return Err
	}
	n.handles.files = append(n.handles.files, n.groupFile)
	stage = "capture-domain-stamp"
	n.groupStamp, e = changesStamp(n.groupFile)
	if e != nil || !n.groupStamp.approved(false) {
		return Err
	}
	stage = "capture-domain-mount"
	n.groupMount, e = retirementFSMount(n.groupFile, unix.CGROUP2_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	stage = "capture-namespaces"
	n.initNamespaces = map[string]string{}
	for _, ns := range []string{"pid", "mnt", "net", "uts", "ipc", "user", "cgroup"} {
		x, e := n.init.Readlink("ns/" + ns)
		if e != nil {
			return Err
		}
		n.initNamespaces[ns] = x
	}
	return nil
}

func (s *applicationSession) Current(ctx context.Context) bool {
	if s == nil || s.closed || s.finished || ctx == nil || ctx.Err() != nil || s.ctx.Err() != nil || !s.request.Valid(time.Now()) || s.native == nil {
		return s.failed("current-admission")
	}
	n := s.native
	if n.daemonCurrent(ctx) != nil || !changesPIDLive(n.initPIDFD) {
		return s.failed("current-daemon")
	}
	raw, e := dockerOutput(ctx, s.client, "inspect", s.cid)
	pid, pe := applicationInspect(raw, s.cid, s.tx, s.image, s.manifest, true)
	birth, be := kernelBirth(n.init, n.initPID)
	status, se := kernelRead(n.init, "status", 32768)
	cg, ce := kernelRead(n.init, "cgroup", 4096)
	if e != nil || pe != nil || pid != n.initPID || be != nil || birth != n.initBirth || se != nil || kernelStatus(status) != nil || ce != nil || string(cg) != "0::"+n.cgroup+"\n" {
		return s.failed("current-init")
	}
	for _, ns := range []string{"pid", "mnt", "net", "uts", "ipc", "user", "cgroup"} {
		own, e := os.Readlink("/proc/self/ns/" + ns)
		guest, ge := n.init.Readlink("ns/" + ns)
		if e != nil || ge != nil || guest != n.initNamespaces[ns] || (guest != own) != (ns != "user") {
			return s.failed("current-namespaces")
		}
	}
	for name, expected := range map[string]string{"memory.max": "268435456", "pids.max": "64", "cpu.max": "100000 100000", "cgroup.type": "domain", "cgroup.freeze": "0"} {
		b, e := kernelRead(n.group, name, 4096)
		if e != nil || strings.TrimSpace(string(b)) != expected {
			return s.failed("current-quotas")
		}
	}
	members, me := kernelRead(n.group, "cgroup.procs", 4096)
	events, ee := kernelRead(n.group, "cgroup.events", 4096)
	stamp, ste := changesStamp(n.groupFile)
	if !(me == nil && ee == nil && ste == nil && stamp == n.groupStamp && kernelMembers(members, n.initPID) == nil && kernelFrozen(events, false) == nil) {
		return s.failed("current-domain")
	}
	if ctx.Err() != nil {
		return s.failed("current-context")
	}
	if n.daemonCurrent(ctx) != nil {
		return s.failed("current-final-daemon")
	}
	return true
}

func (s *applicationSession) Run(ctx context.Context, values aa.SelectedValues) (succeeded bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stage := "selected-admission"
	defer func() {
		if err != nil {
			s.noteFailure(stage)
			succeeded = false
			err = applicationFailureAt(s.failureCode(stage), err)
		}
	}()
	if s.used || !values.Valid(s.request) || !s.Current(ctx) {
		return false, Err
	}
	s.used = true
	stage = "selected-write"
	if aa.WriteFrame(s.input, aa.SelectedLimit, values) != nil {
		return false, Err
	}
	stage = "selected-close"
	if s.input.Close() != nil {
		return false, Err
	}
	var outcome aa.BootstrapOutcome
	stage = "outcome-frame"
	if aa.ReadFrame(s.output, aa.PublicLimit, &outcome) != nil {
		return false, Err
	}
	stage = "outcome-binding"
	if !outcome.Matches(s.request) {
		return false, Err
	}
	stage = "outcome-eof"
	if aa.EOF(s.output) != nil {
		return false, Err
	}
	waitErr := <-s.wait
	s.wait = nil
	stage = "stderr-join"
	stderrErr := <-s.stderrDone
	s.stderrDone = nil
	if stderrErr != nil {
		return false, Err
	}
	stage = "terminal-current"
	if ctx.Err() != nil || s.ctx.Err() != nil || s.native.daemonCurrent(ctx) != nil {
		return false, Err
	}
	stage = "terminal-inspect"
	raw, e := dockerOutput(ctx, s.client, "inspect", s.cid)
	code, pe := applicationInspect(raw, s.cid, s.tx, s.image, s.manifest, false)
	if e != nil || pe != nil {
		if e == nil && pe != nil {
			return false, pe
		}
		return false, Err
	}
	stage = "terminal-actor"
	if applicationExit(s.command.ProcessState, waitErr, code, outcome.Succeeded) != nil {
		return false, Err
	}
	if e = s.retired(); e != nil {
		return false, e
	}
	// No Exec is ever dispatched in this domain. Start has a terminal joined
	// actor and the original PID1/domain is empty before a non-force removal.
	stage = "terminal-journal"
	if applicationWrite(s.state, "application-terminal.json", outcome) != nil {
		return false, Err
	}
	stage = "container-remove"
	raw, e = dockerOutput(ctx, s.client, "rm", s.cid)
	if e != nil || strings.TrimSpace(string(raw)) != s.cid || s.retired() != nil {
		return false, Err
	}
	stage = "inventory-read"
	raw, e = dockerOutput(ctx, s.client, "container", "ls", "--all", "--no-trunc", "--format={{.ID}}")
	if e != nil {
		return false, Err
	}
	stage = "inventory-shape"
	for _, line := range strings.Fields(string(raw)) {
		if !regexpContainerID(line) || line == s.cid {
			return false, Err
		}
	}
	stage = "cleanup-current"
	if s.native.daemonCurrent(ctx) != nil {
		return false, Err
	}
	s.finished = true
	stage = "cleanup-close"
	if s.closeLocked() != nil {
		return false, Err
	}
	stage = "final-context"
	if ctx.Err() != nil {
		return false, Err
	}
	return outcome.Succeeded, nil
}
func applicationExit(state *os.ProcessState, waitErr error, code int, succeeded bool) error {
	expected := 1
	if succeeded {
		expected = 0
	}
	if state == nil || !state.Exited() || state.ExitCode() != expected || code != expected {
		return Err
	}
	if expected == 0 && waitErr != nil {
		return Err
	}
	if expected == 1 {
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) || exit.ProcessState != state {
			return Err
		}
	}
	return nil
}
func (s *applicationSession) retired() (err error) {
	stage := "retirement-init"
	defer func() {
		if err != nil {
			s.noteFailure(stage)
			err = applicationFailureAt(s.failureCode(stage), err)
		}
	}()
	n := s.native
	if n == nil || n.initPIDFD == nil {
		return Err
	}
	p := []unix.PollFd{{Fd: int32(n.initPIDFD.Fd()), Events: unix.POLLIN}}
	count, e := unix.Poll(p, 0)
	if e != nil || !applicationTerminalEvents(count, p[0].Revents) {
		return Err
	}
	stage = "retirement-root"
	stamp, se := changesStamp(s.cgroupRoot)
	mount, me := retirementFSMount(s.cgroupRoot, unix.CGROUP2_SUPER_MAGIC)
	if se != nil || me != nil || stamp != s.cgroupRootStamp || mount != s.cgroupRootMount {
		return Err
	}
	stage = "retirement-domain"
	events, ee := applicationGroupRead(n.groupFile, "cgroup.events")
	members, me := applicationGroupRead(n.groupFile, "cgroup.procs")
	originalRemoved := false
	stage = "retirement-removed"
	if ee != nil || me != nil {
		var st unix.Stat_t
		known := func(e error) bool { return e == unix.ENOENT || e == unix.ENODEV }
		if !known(ee) || !known(me) || unix.Fstat(int(n.groupFile.Fd()), &st) != nil || st.Nlink != 0 {
			return Err
		}
		originalRemoved = true
	} else {
		empty, parsed := retirementEvents(events)
		if parsed != nil || !empty || len(bytes.TrimSpace(members)) != 0 {
			return Err
		}
	}
	stage = "retirement-path"
	fd, oe := unix.Openat2(int(s.cgroupRoot.Fd()), strings.TrimPrefix(n.cgroup, "/"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	// Named absence alone cannot turn a renamed populated domain into retirement.
	// The original held kernfs directory must also be natively unlinked.
	if oe == unix.ENOENT && originalRemoved {
		return nil
	}
	if oe != nil {
		return Err
	}
	if originalRemoved {
		unix.Close(fd)
		return Err
	}
	stage = "retirement-identity"
	f := os.NewFile(uintptr(fd), "anv-application-retired-group")
	fresh, fe := changesStamp(f)
	fc := f.Close()
	if fe != nil || fc != nil || fresh != n.groupStamp {
		return Err
	}
	return nil
}

// Non-thread pidfds report IN while the task is an exited zombie, and IN|HUP
// after the original task is reaped. No other readiness/error combination is
// a terminal witness. The descriptor remains the original retained pidfd.
func applicationTerminalEvents(count int, events int16) bool {
	return count == 1 && (events == unix.POLLIN || events == unix.POLLIN|unix.POLLHUP)
}

func applicationGroupRead(group *os.File, name string) ([]byte, error) {
	if group == nil || name != "cgroup.events" && name != "cgroup.procs" {
		return nil, Err
	}
	fd, e := unix.Openat2(int(group.Fd()), name, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV})
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "anv-application-native-domain-state")
	raw, re := io.ReadAll(io.LimitReader(f, 4097))
	ce := f.Close()
	if re != nil || ce != nil || len(raw) > 4096 {
		return nil, Err
	}
	return raw, nil
}
func (s *applicationSession) Close() error { s.mu.Lock(); defer s.mu.Unlock(); return s.closeLocked() }
func (s *applicationSession) closeLocked() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.cancel()
	bad := false
	// Owned stdin closes before waiting, including a pre-selected-frame refusal.
	for _, f := range []*os.File{s.input, s.output, s.stderr} {
		if f != nil {
			if e := f.Close(); e != nil && !errors.Is(e, os.ErrClosed) {
				s.noteFailure("close-pipes")
				bad = true
			}
		}
	}
	if s.stop != nil && !s.stop() {
		<-s.stopped
	}
	if s.wait != nil {
		<-s.wait
		s.wait = nil
	}
	if s.stderrDone != nil {
		<-s.stderrDone
		s.stderrDone = nil
	}
	if s.native != nil && s.native.close() != nil {
		s.noteFailure("close-native")
		bad = true
	}
	if s.state != nil && s.state.Close() != nil {
		s.noteFailure("close-state")
		bad = true
	}
	if bad {
		return applicationFailureAt(s.failureCode("cleanup-close"), Err)
	}
	return nil
}
