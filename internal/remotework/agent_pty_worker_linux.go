//go:build linux

package remotework

import (
	"context"
	"errors"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type agentPTYChildInit struct {
	Kind      string          `json:"kind"`
	Hello     agentPTYHello   `json:"hello"`
	Request   agentPTYRequest `json:"request"`
	ParentPID int             `json:"parent_pid"`
	Deadline  int64           `json:"deadline"`
}
type agentPTYChildResult struct {
	Kind    string         `json:"kind"`
	Result  agentPTYResult `json:"result"`
	Success bool           `json:"success"`
}

const agentPTYChildKind = "anv-private-online-pty-child-1"

func ptyWorkerConfiguration(ctx context.Context, name string, hello agentPTYHello, identity func() (string, string, string, error)) (WorkerConfig, guard.OnlinePolicy, func() bool, error) {
	var c WorkerConfig
	var p guard.OnlinePolicy
	raw, id, e := privateRead(name, 65536)
	if e != nil {
		return c, p, nil, Err
	}
	defer clear(raw)
	if canonical(raw, &c) != nil || !c.valid() || c.Backend != "docker" || !digestString(c.OnlinePolicySHA256, 64) {
		return c, p, nil, Err
	}
	policyName := filepath.Join(filepath.Dir(name), "online-policy.json")
	public, pid, e := privateRead(policyName, 65536)
	if e != nil {
		return c, p, nil, Err
	}
	defer clear(public)
	if canonical(public, &p) != nil || hash(public) != c.OnlinePolicySHA256 || guard.ValidateOnlinePolicy(p) != nil {
		return c, p, nil, Err
	}
	m, b, x, e := identity()
	expected := workerBinding{m, b, runtime.GOARCH, x, hash(raw)}
	h := hello.Header
	if e != nil || hello.Kind != agentPTYProtocol || h.Kind != agentPTYProtocol || !digestString(h.Nonce, 32) || !digestString(h.RequestSHA256, 64) || h.Backend != c.Backend || h.Image != c.Image || h.PolicySHA256 != c.OnlinePolicySHA256 || h.Expected != expected || !ptyGeometry(hello.Rows, hello.Columns) {
		return c, p, nil, Err
	}
	r, e := os.OpenRoot(c.StateParent)
	if e != nil {
		return c, p, nil, Err
	}
	private := securefs.PrivateRoot(r)
	ce := r.Close()
	if !private || ce != nil {
		return c, p, nil, Err
	}
	configSHA := hash(raw)
	var currentMu sync.Mutex
	current := func() bool {
		currentMu.Lock()
		defer currentMu.Unlock()
		if ctx.Err() != nil {
			return false
		}
		now, nid, e := privateRead(name, 65536)
		if e != nil {
			return false
		}
		defer clear(now)
		pol, npid, e := privateRead(policyName, 65536)
		if e != nil {
			return false
		}
		defer clear(pol)
		nm, nb, nx, e := identity()
		return e == nil && nid == id && hash(now) == configSHA && npid == pid && hash(pol) == c.OnlinePolicySHA256 && nm == m && nb == b && nx == x
	}
	return c, p, current, nil
}

func serveAgentPTY(ctx context.Context, name string, hello agentPTYHello, in io.Reader, out io.Writer, identity func() (string, string, string, error)) error {
	if ctx.Err() != nil || os.Geteuid() != 0 {
		return Err
	}
	c, policy, current, e := ptyWorkerConfiguration(ctx, name, hello, identity)
	if e != nil {
		return Err
	}
	state := filepath.Join(c.StateParent, "remote-"+hello.Header.Nonce)
	if !current() || guard.InitRuntimeState(state) != nil || guardedAgentCapability(ctx, state, c, policy) != nil || !current() {
		return Err
	}
	if frameWrite(out, agentHeaderLimit, agentPTYReadyFrame{agentPTYReady, hello}) != nil || !current() {
		return Err
	}
	var req agentPTYRequest
	if frameRead(in, requestLimit, &req) != nil || !validPTYRequest(req) || req.Nonce != hello.Header.Nonce || req.PolicySHA256 != hello.Header.PolicySHA256 || req.Rows != hello.Rows || req.Columns != hello.Columns || ptyRequestDigest(req) != hello.Header.RequestSHA256 || !current() {
		return Err
	}
	auth, e := readAgentAuth(in, hello.Header)
	if e != nil {
		return Err
	}
	defer clear(auth.Token)
	if agentContains(req.Files, req.Argv, auth.Token) || !current() {
		return Err
	}
	return runAgentPTYChild(ctx, hello, req, auth, in, out, current)
}

func openAgentPTY(rows, cols uint16) (master int, slave *os.File, err error) {
	master = -1
	if !ptyGeometry(rows, cols) {
		return -1, nil, Err
	}
	fd, e := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, nil, Err
	}
	accepted := false
	defer func() {
		if !accepted {
			unix.Close(fd)
			if slave != nil {
				slave.Close()
			}
		}
	}()
	if unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0) != nil {
		return -1, nil, Err
	}
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TIOCGPTPEER), uintptr(unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC))
	if errno != 0 {
		return -1, nil, Err
	}
	slave = os.NewFile(peer, "anv-owned-worker-slave")
	if slave == nil {
		unix.Close(int(peer))
		return -1, nil, Err
	}
	term, e := unix.IoctlGetTermios(int(peer), unix.TCGETS)
	if e != nil {
		return -1, nil, Err
	}
	term.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	term.Oflag &^= unix.OPOST
	term.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	term.Cflag &^= unix.CSIZE | unix.PARENB
	term.Cflag |= unix.CS8
	term.Cc[unix.VMIN] = 1
	term.Cc[unix.VTIME] = 0
	if unix.IoctlSetTermios(int(peer), unix.TCSETS, term) != nil || unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols}) != nil {
		return -1, nil, Err
	}
	accepted = true
	return fd, slave, nil
}
func agentPTYReadyFD(ctx context.Context, fd int, event int16) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: event}}
		n, e := unix.Poll(p, 50)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return Err
		}
		if n > 0 {
			if p[0].Revents&(event|unix.POLLHUP) != 0 {
				return nil
			}
			return Err
		}
	}
}
func agentPTYRead(ctx context.Context, fd int, p []byte) (int, error) {
	for {
		if e := agentPTYReadyFD(ctx, fd, unix.POLLIN); e != nil {
			return 0, e
		}
		n, e := unix.Read(fd, p)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e == unix.EIO {
			return 0, io.EOF
		}
		if n == 0 && e == nil {
			return 0, io.EOF
		}
		if e != nil {
			return 0, e
		}
		return n, e
	}
}
func agentPTYWrite(ctx context.Context, fd int, p []byte) error {
	for len(p) > 0 {
		if e := agentPTYReadyFD(ctx, fd, unix.POLLOUT); e != nil {
			return e
		}
		n, e := unix.Write(fd, p)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil || n <= 0 {
			return Err
		}
		p = p[n:]
	}
	return nil
}

func runAgentPTYChild(parent context.Context, h agentPTYHello, r agentPTYRequest, auth agentAuth, in io.Reader, out io.Writer, current func() bool) (err error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || guard.CheckOnlineOwnerPlatform() != nil {
		return Err
	}
	incoming, e := ownAgentPTYPipe(in, unix.O_RDONLY)
	if e != nil {
		return Err
	}
	defer func() {
		if incoming.Close() != nil {
			err = Err
		}
	}()
	outgoing, e := ownAgentPTYPipe(out, unix.O_WRONLY)
	if e != nil {
		return Err
	}
	defer func() {
		if outgoing.Close() != nil {
			err = Err
		}
	}()
	in, out = incoming.file, outgoing.file
	reader, writer := incoming, outgoing
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); reader.Close(); writer.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
		if parent.Err() != nil {
			err = Err
		}
	}()
	master, slave, e := openAgentPTY(r.Rows, r.Columns)
	if e != nil {
		return Err
	}
	defer func() {
		if unix.Close(master) != nil {
			err = Err
		}
	}()
	ir, iw, e := os.Pipe()
	if e != nil {
		slave.Close()
		return Err
	}

	originalInit := iw
	var initOnce sync.Once
	var initCloseErr error
	closeInit := func() error { initOnce.Do(func() { initCloseErr = originalInit.Close() }); return initCloseErr }
	defer func() {
		if closeInit() != nil {
			err = Err
		}
	}()
	rr, rw, e := os.Pipe()
	if e != nil {
		slave.Close()
		ir.Close()
		closeInit()
		return Err
	}
	pfd, e := unix.PidfdOpen(os.Getpid(), 0)
	if e != nil {
		slave.Close()
		ir.Close()
		closeInit()
		rr.Close()
		rw.Close()
		return Err
	}
	parentFD := os.NewFile(uintptr(pfd), "anv-parent-lifetime")
	defer func() {
		for _, f := range []*os.File{rr, parentFD} {
			if f != nil && f.Close() != nil {
				err = Err
			}
		}
	}()
	null, e := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if e != nil {
		slave.Close()
		ir.Close()
		rw.Close()
		return Err
	}
	defer func() {
		if null.Close() != nil {
			err = Err
		}
	}()
	command := exec.Command("/proc/self/exe", "remote-agent-pty-worker")
	command.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/", "LC_ALL=C"}
	command.Stdin, command.Stdout, command.Stderr = slave, slave, null
	command.ExtraFiles = []*os.File{ir, rw, parentFD}
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}

	if !current() {
		slave.Close()
		ir.Close()
		rw.Close()
		return Err
	}
	process, e := startAgentPTYProcess(ctx, command, agentPTYChildGrace, func() { closeInit() })
	if e != nil {
		slave.Close()
		ir.Close()
		rw.Close()
		closeInit()
		if process != nil {
			<-process.wait
			process.close()
		}
		return Err
	}
	defer func() {
		if process.close() != nil {
			err = Err
		}
	}()
	wait := process.wait
	childJoined := false
	defer func() {
		if !childJoined {
			if iw != nil {
				closeInit()
			}
			cancel()
			<-wait
		}
	}()
	sc, ic, rc := slave.Close(), ir.Close(), rw.Close()
	if sc != nil || ic != nil || rc != nil {
		return Err
	}
	result := make(chan struct {
		r agentPTYChildResult
		e error
	}, 1)
	go func() {
		var x agentPTYChildResult
		e := frameRead(rr, resultLimit, &x)
		if e == nil {
			e = realEOF(rr)
		}
		result <- struct {
			r agentPTYChildResult
			e error
		}{x, e}
	}()
	resultJoined := false
	defer func() {
		if !resultJoined {
			rr.Close()
			<-result
			rr = nil
		}
	}()
	deadline, _ := ctx.Deadline()
	init := agentPTYChildInit{agentPTYChildKind, h, r, os.Getpid(), deadline.UnixNano()}
	if frameWrite(iw, requestLimit+agentHeaderLimit, init) != nil || writeAgentAuth(iw, auth) != nil || closeInit() != nil {
		return Err
	}
	var output sync.Mutex
	seq := uint64(0)
	send := func(x agentPTYEvent) error {
		output.Lock()
		defer output.Unlock()
		seq++
		if seq > agentPTYFrameLimit {
			return Err
		}
		x.Nonce = r.Nonce
		x.Sequence = seq
		return frameWrite(out, resultLimit, x)
	}
	if send(agentPTYEvent{Kind: "started"}) != nil {
		return Err
	}
	var ending atomic.Bool
	controlsJoined, streamJoined := false, false
	controls := make(chan error, 1)
	stream := make(chan error, 1)
	go func() {
		expected := uint64(1)
		total, resize := 0, 0
		var detach ptyDetachFilter
		for {
			var x agentPTYControl
			e := readPTYControl(in, &x)
			if e != nil {
				if ending.Load() && e == io.EOF {
					controls <- nil
				} else {
					controls <- Err
					cancel()
				}
				return
			}
			if !validPTYControl(x, r.Nonce, expected) {
				controls <- Err
				cancel()
				return
			}
			expected++
			switch x.Kind {
			case "input":
				total += len(x.Data)
				safe, se := detach.feed(x.Data)
				if total > outputLimit || se != nil || !process.exited.Load() && agentPTYWrite(ctx, master, safe) != nil && !process.exited.Load() {
					controls <- Err
					cancel()
					return
				}
			case "resize":
				resize++
				if resize > agentPTYResizeLimit || !process.exited.Load() && (!current() || unix.IoctlSetWinsize(master, unix.TIOCSWINSZ, &unix.Winsize{Row: x.Rows, Col: x.Columns}) != nil) && !process.exited.Load() {
					controls <- Err
					cancel()
					return
				}
			case "abort":
				controls <- Err
				cancel()
				return
			}
		}
	}()
	go func() {
		var data [agentPTYChunk]byte
		total := 0
		for {
			n, e := agentPTYRead(ctx, master, data[:])
			if n > 0 {
				total += n
				if total > outputLimit || send(agentPTYEvent{Kind: "output", Data: data[:n]}) != nil {
					stream <- Err
					cancel()
					return
				}
			}
			if e != nil {
				if errors.Is(e, io.EOF) {
					stream <- nil
				} else {
					stream <- Err
					cancel()
				}
				return
			}
		}
	}()
	pumpsJoined := false
	defer func() {
		if !pumpsJoined {
			cancel()
			if !controlsJoined {
				<-controls
			}
			if !streamJoined {
				<-stream
			}
		}
	}()
	var outcome struct {
		r agentPTYChildResult
		e error
	}
	select {
	case outcome = <-result:
		resultJoined = true
	case <-ctx.Done():
		return Err
	}
	select {
	case e = <-wait:
		childJoined = true
	case <-ctx.Done():
		return Err
	}
	if e != nil || outcome.e != nil || !outcome.r.Success || outcome.r.Kind != agentPTYChildKind || !validPTYResult(outcome.r.Result, h.Header, r.Candidates) || agentContains(outcome.r.Result.Files, nil, auth.Token) || ctx.Err() != nil || !current() {
		return Err
	}
	e = <-stream
	streamJoined = true
	if e != nil {
		return Err
	}
	ending.Store(true)
	if send(agentPTYEvent{Kind: "ending"}) != nil {
		return Err
	}
	joinTimer := time.NewTimer(agentPTYJoinLimit)
	select {
	case e = <-controls:
		controlsJoined = true
	case <-joinTimer.C:
		cancel()
		return Err
	case <-ctx.Done():
		return Err
	}
	if !joinTimer.Stop() {
		select {
		case <-joinTimer.C:
		default:
		}
	}
	if e != nil {
		return Err
	}
	pumpsJoined = true
	if ctx.Err() != nil || !current() || send(agentPTYEvent{Kind: "result", Result: &outcome.r.Result}) != nil || !current() {
		return Err
	}
	return nil
}

type agentPTYOwnedPipe struct {
	file *os.File
	once sync.Once
	err  error
}

func (p *agentPTYOwnedPipe) Close() error { p.once.Do(func() { p.err = p.file.Close() }); return p.err }
func ownAgentPTYPipe(value any, access int) (*agentPTYOwnedPipe, error) {
	original, ok := value.(*os.File)
	if !ok || original == nil {
		return nil, Err
	}
	raw, e := original.SyscallConn()
	if e != nil {
		return nil, Err
	}
	fd := -1
	var operation error
	e = raw.Control(func(number uintptr) {
		var before, after, actual unix.Stat_t
		if unix.Fstat(int(number), &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFIFO {
			operation = Err
			return
		}
		fd, operation = unix.Open("/proc/self/fd/"+strconv.Itoa(int(number)), access|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if operation != nil {
			return
		}
		if unix.Fstat(int(number), &after) != nil || unix.Fstat(fd, &actual) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Dev != actual.Dev || before.Ino != actual.Ino || before.Mode != actual.Mode {
			operation = Err
		}
	})
	if e != nil || operation != nil || fd < 0 {
		if fd >= 0 {
			unix.Close(fd)
		}
		return nil, Err
	}
	return &agentPTYOwnedPipe{file: os.NewFile(uintptr(fd), "anv-owned-worker-framing-pipe")}, nil
}

const agentPTYChildGrace = 60 * time.Second

// Atomic Start pidfd acquisition prevents cancellation-before-identity races.
// SIGTERM lets the fixed runner's original guard defers revoke egress; the new
// supervisor grace never changes provider/cleanup deadlines or grants authority.
type agentPTYOwnedProcess struct {
	pidfd      int
	wait       chan error
	done       chan struct{}
	cancelDone chan struct{}
	stop       func() bool
	exited     atomic.Bool
	forced     atomic.Bool
}

func startAgentPTYProcess(ctx context.Context, cmd *exec.Cmd, grace time.Duration, beforeCancel func()) (*agentPTYOwnedProcess, error) {
	if ctx == nil || ctx.Err() != nil || grace <= 0 || grace > agentPTYChildGrace {
		return nil, Err
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	if cmd.SysProcAttr.PidFD != nil {
		return nil, Err
	}
	fd := -1
	cmd.SysProcAttr.PidFD = &fd
	if cmd.Start() != nil {
		return nil, Err
	}
	p := &agentPTYOwnedProcess{pidfd: fd, wait: make(chan error, 1), done: make(chan struct{}), cancelDone: make(chan struct{})}
	go func() { e := cmd.Wait(); p.exited.Store(true); p.wait <- e; close(p.done) }()
	// A successful native PidFD Start is required. The caller closes its private
	// init pipe before joining an impossible/unsupported no-pidfd launch; no auth
	// or backend action has been sent and there is no numeric-PID signal fallback.
	if fd < 0 {
		return p, Err
	}
	p.stop = context.AfterFunc(ctx, func() {
		defer close(p.cancelDone)
		if beforeCancel != nil {
			beforeCancel()
		}
		_ = unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-p.done:
			return
		case <-timer.C:
			p.forced.Store(true)
			_ = unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
			<-p.done
		}
	})
	return p, nil
}
func (p *agentPTYOwnedProcess) close() error {
	if p.stop != nil && !p.stop() {
		<-p.cancelDone
	}
	<-p.done
	if p.pidfd >= 0 {
		e := unix.Close(p.pidfd)
		p.pidfd = -1
		if e != nil {
			return Err
		}
	}
	return nil
}
