//go:build linux

package guard

// Private interactive owner integration, not public admission. IO pumps own no
// journal/controller state; the serialized caller alone dispatches controls.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// The fixed owner detach sequence is reserved before writing to the daemon.
// One possible prefix is held across reads; all other normal input is exact.
// A detach aborts without flushing the current unsent chunk or granting a result.
type podmanTTYDetachInput struct{ prefix bool }

func (p *podmanTTYDetachInput) feed(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	out := make([]byte, 0, len(raw)+1)
	if p.prefix {
		p.prefix = false
		if raw[0] == 0x11 {
			return nil, true
		}
		out = append(out, 0x10)
	}
	if index := bytes.Index(raw, []byte{0x10, 0x11}); index >= 0 {
		return append(out, raw[:index]...), true
	}
	if raw[len(raw)-1] == 0x10 {
		p.prefix = true
		raw = raw[:len(raw)-1]
	}
	return append(out, raw...), false
}

func (t *podmanTerminal) size() (unix.Winsize, error) {
	if t == nil || t.closed || podmanTerminalForeground(t.input) != nil {
		return unix.Winsize{}, Err
	}
	size, e := unix.IoctlGetWinsize(t.input, unix.TIOCGWINSZ)
	if e != nil || size.Row == 0 || size.Col == 0 {
		return unix.Winsize{}, workRefused("Podman terminal requires nonzero owner geometry")
	}
	return *size, nil
}

func podmanExecTTYAttach(ctx context.Context, id string, terminal *podmanTerminal, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error, resize func(context.Context, uint16, uint16) error) (wire podmanExecWire, err error) {
	stage := "TTY attach admission"
	var ownerDetachRequested atomic.Bool
	defer func() {
		if err != nil {
			if ownerDetachRequested.Load() {
				stage = "TTY owner requested detach"
			}
			err = podmanStageFailure(err, stage, nil)
		}
	}()
	if !regexpContainerID(id) || ctx.Err() != nil || current(ctx) != nil || terminal == nil || resize == nil {
		return wire, Err
	}
	initial, e := terminal.size()
	if e != nil {
		return wire, e
	}
	session, stopSession := context.WithTimeout(ctx, time.Hour)
	defer stopSession()
	stage = "TTY authenticated dial"
	conn, e := dial(session, "unix", "")
	if e != nil {
		return wire, Err
	}
	defer conn.Close()
	ioContext, stopIO := context.WithCancel(session)
	defer stopIO()
	controlContext, stopControls := context.WithCancel(session)
	defer stopControls()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		<-ioContext.Done()
		conn.Close()
	}()
	defer func() { stopIO(); conn.Close(); <-watchDone }()
	stage = "TTY upgrade request/deadline"
	if conn.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return wire, Err
	}
	body, e := json.Marshal(map[string]any{"Detach": false, "Tty": true, "h": initial.Row, "w": initial.Col})
	if e != nil {
		return wire, Err
	}
	req, e := http.NewRequest("POST", "http://anv.invalid/v4.9.3/libpod/exec/"+id+"/start", bytes.NewReader(body))
	if e != nil {
		return wire, Err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	if req.Write(conn) != nil {
		return wire, errPodmanMutationUnknown
	}
	header := &execHeaderReader{conn: conn, remaining: 16384}
	buffer := bufio.NewReader(header)
	response, e := http.ReadResponse(buffer, req)
	stage = "TTY upgrade response"
	if e != nil {
		return wire, errPodmanMutationUnknown
	}
	wire, e = execWireHeaderMode(response, true)
	if e != nil {
		return wire, errPodmanMutationUnknown
	}
	header.stream = true // preserve all buffered raw post-header bytes
	stage = "TTY upgrade binding/raw entry"
	if conn.SetDeadline(time.Time{}) != nil || current(session) != nil || terminal.enterRaw() != nil {
		return wire, errPodmanMutationUnknown
	}
	type inputOutcome struct {
		err     error
		stopped bool
	}
	inputDone, outputDone := make(chan inputOutcome, 1), make(chan error, 1)
	var inputStopRequested atomic.Bool
	var fatalIO atomic.Bool
	failIO := func() {
		fatalIO.Store(true)
		stopControls()
		stopIO()
	}
	go func() {
		var data [16384]byte
		var detachInput podmanTTYDetachInput
		total := 0
		for {
			n, e := terminal.read(ioContext, data[:])
			if n > execCaptureLimit-total {
				failIO()
				inputDone <- inputOutcome{err: workRefused("Podman interactive input byte bound")}
				return
			}
			total += n
			if n > 0 {
				payload, detached := detachInput.feed(data[:n])
				if detached {
					ownerDetachRequested.Store(true)
					failIO() // stop controls/owned socket now; never flush unsent input
					inputDone <- inputOutcome{err: errPodmanMutationUnknown}
					return
				}
				if _, writeErr := io.Copy(conn, bytes.NewReader(payload)); writeErr != nil {
					failIO()
					inputDone <- inputOutcome{err: writeErr}
					return
				}
			}
			if e != nil {
				// Only our explicit cancellation of a pending owned READ is
				// suppressible after normal output EOF. Bound/terminal/socket
				// failures are sticky even if EOF becomes ready concurrently.
				stopped := errors.Is(e, context.Canceled) && inputStopRequested.Load()
				if !stopped {
					failIO()
				}
				inputDone <- inputOutcome{err: e, stopped: stopped}
				return
			}
		}
	}()
	go func() {
		var data [16384]byte
		total := 0
		for {
			n, e := buffer.Read(data[:])
			if n > execCaptureLimit-total {
				failIO()
				outputDone <- workRefused("Podman interactive output byte bound")
				return
			}
			total += n
			if n > 0 {
				if _, writeErr := terminal.write(ioContext, data[:n]); writeErr != nil {
					failIO()
					outputDone <- writeErr
					return
				}
			}
			if e != nil {
				// EOF stops controls immediately, but the owner requests the
				// healthy input-reader stop before canceling its IO context.
				stopControls()
				if e != io.EOF {
					failIO()
				}
				outputDone <- e
				return
			}
		}
	}()
	inputJoined, outputJoined := false, false
	defer func() {
		stopIO()
		conn.Close()
		if !inputJoined {
			<-inputDone
		}
		if !outputJoined {
			<-outputDone
		}
	}()
	changes := time.NewTicker(100 * time.Millisecond)
	defer changes.Stop()
	last, dispatched := initial, 0
	initialAcknowledged := false
	// The start body's initial geometry is best-effort in pinned Libpod.
	// Reserve and acknowledge one initial control, then coalesce later changes.
	stage = "TTY initial resize"
	if !fatalIO.Load() && controlContext.Err() == nil {
		dispatched++
		if resize(controlContext, initial.Row, initial.Col) != nil {
			return wire, errPodmanMutationUnknown
		}
		initialAcknowledged = true
	} else {
		return wire, errPodmanMutationUnknown
	}
	for {
		select {
		case <-session.Done():
			stage = "TTY session cancelled"
			return wire, errPodmanMutationUnknown
		case <-inputDone:
			inputJoined = true
			stage = "TTY unexpected owner input completion"
			return wire, errPodmanMutationUnknown // owner EOF/read/write error is not completion
		case outputErr := <-outputDone:
			outputJoined = true
			inputStopRequested.Store(true)
			stopIO()
			conn.Close()
			input := <-inputDone
			inputJoined = true
			stage = "TTY missing initial resize acknowledgement"
			if !initialAcknowledged {
				return wire, errPodmanMutationUnknown
			}
			stage = "TTY fatal IO before output completion"
			if fatalIO.Load() {
				return wire, errPodmanMutationUnknown
			}
			stage = "TTY input not intentionally stopped at output completion"
			if !input.stopped {
				return wire, errPodmanMutationUnknown
			}
			stage = "TTY output completion is not EOF"
			if outputErr != io.EOF {
				return wire, errPodmanMutationUnknown
			}
			stage = "TTY session cancelled at output completion"
			if session.Err() != nil {
				return wire, errPodmanMutationUnknown
			}
			stage = "TTY output completion binding"
			if current(session) != nil {
				return wire, errPodmanMutationUnknown
			}
			// Raw EOF alone grants no result: the owner must still verify exact
			// exec/CID terminal state, then freeze/collect/seal/cleanup normally.
			return wire, nil
		case <-changes.C:
			if fatalIO.Load() || controlContext.Err() != nil {
				continue
			}
			size, e := terminal.size()
			stage = "TTY owner geometry refresh"
			if e != nil {
				return wire, errPodmanMutationUnknown
			}
			if size.Row == last.Row && size.Col == last.Col {
				continue // read-only geometry refresh never dispatches a POST flood
			}
			if dispatched >= podmanWorkResizeLimit {
				stage = "TTY resize count bound"
				return wire, workRefused("Podman dispatched resize count exhausted")
			}
			dispatched++
			stage = "TTY changed resize"
			if resize(controlContext, size.Row, size.Col) != nil {
				return wire, errPodmanMutationUnknown
			}
			last = size
		}
	}
}

func (g *journaledPodman) resizeTTYLocked(ctx context.Context, id string, argv []string, rows, columns uint16) error {
	if rows == 0 || columns == 0 || g.current(ctx) != nil || !g.j.state.work || g.j.state.execution != id || g.j.state.pending != "exec-start" || g.j.state.resizePending || g.native(ctx, false) != nil {
		return Err
	}
	if g.j.state.resizes == 0 {
		// Upgrade headers can precede the locked conmon start. Read-only
		// readiness must precede the first real resize; no POST retry.
		ready, stop := context.WithTimeout(ctx, 3*time.Second)
		defer stop()
		for {
			_, raw, e := g.w.operation(ready, podmanExecInspect, id, nil)
			if e != nil {
				return Err
			}
			_, complete, e := podmanExecStateMode(raw, id, g.w.cid, argv, true, true, true)
			if e != nil || complete {
				return Err // early terminal remains conservative/unqualified here
			}
			value, e := podmanJSON(raw)
			if e != nil {
				return Err
			}
			if podmanObject(value)["Running"] == true {
				break
			}
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-ready.Done():
				timer.Stop()
				return Err
			case <-timer.C:
			}
		}
	}
	if g.j.appendRecord("exec-resize-begin", "", nil, nil, id) != nil || g.current(ctx) != nil || g.native(ctx, false) != nil {
		return Err
	}
	if _, _, e := g.w.operation(ctx, podmanExecResize, id, map[string]uint16{"h": rows, "w": columns}); e != nil || g.current(ctx) != nil || g.native(ctx, false) != nil || g.j.appendRecord("exec-resize-ack", "", nil, nil, id) != nil || g.current(ctx) != nil || g.native(ctx, false) != nil {
		return errPodmanMutationUnknown
	}
	return nil
}

func (g *journaledPodman) execTTY(ctx context.Context, argv []string, terminal *podmanTerminal) (result podmanExecResult, cleanup podmanSealedCleanup, err error) {
	stage := "TTY owner admission"
	var cause error
	defer func() {
		if err != nil {
			result = podmanExecResult{}
			err = podmanStageFailure(err, stage, cause)
		}
	}()
	if g == nil || terminal == nil {
		return result, nil, Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ownerCtx := ctx // sealing revokes the linked actor lifetime
	ctx, done := g.context(ctx)
	defer done()
	// g.close cancels the immutable lifetime BEFORE waiting for this mutex.
	// Pumps never touch g/j or acquire it; controls run in this one owner actor.
	if g.current(ctx) != nil || !validExecInput(argv, nil) || !g.j.state.work || g.j.state.phase != "running" || g.j.state.pending != "" || g.w.execBlocked || g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	spec := podmanExecSpec{AttachStdin: true, AttachStdout: true, AttachStderr: true, DetachKeys: execDetachKeys, Tty: true, Cmd: append([]string{}, argv...), Env: []string{}, User: "65534:65534", WorkingDir: "/work"}
	stage = "TTY exec create publication/native gate"
	if g.publishLive(ctx, "exec-create-begin", "") != nil || g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	g.w.execBlocked = true
	stage = "TTY exec create exchange"
	_, raw, e := g.w.operation(ctx, podmanExecCreate, g.w.cid, spec)
	result.candidate = podmanCandidateCID(raw)
	if e != nil || result.candidate == "" {
		cause = e
		return result, nil, g.fail()
	}
	result.id = result.candidate
	stage = "TTY created exec inspection exchange"
	_, raw, e = g.w.operation(ctx, podmanExecInspect, result.id, nil)
	if e != nil {
		cause = e
		return result, nil, g.fail()
	}
	stage = "TTY created exec binding/start publication/native gate"
	if _, _, e := podmanExecStateMode(raw, result.id, g.w.cid, argv, true, false, true); e != nil || g.native(ctx, false) != nil || g.publishLive(ctx, "exec-create-ack", result.id) != nil || g.publishLive(ctx, "exec-start-begin", "") != nil || g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	result.wire, e = podmanExecTTYAttach(ctx, result.id, terminal, g.w.dial, g.w.api.current, func(ctx context.Context, rows, columns uint16) error {
		return g.resizeTTYLocked(ctx, result.id, argv, rows, columns)
	})
	// All owned IO/control/watcher users have joined before restore, on BOTH
	// success and failure. A restoration error cannot expose files or a patch.
	closed := terminal.finish()
	stage = "TTY joined attach IO"
	if e != nil {
		cause = e
		return result, nil, g.fail()
	}
	stage = "TTY joined terminal restoration"
	if closed != nil {
		return result, nil, g.fail()
	}
	stage = "TTY joined original native gate"
	if g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	stage = "TTY joined current binding"
	if g.current(ctx) != nil {
		return result, nil, g.fail()
	}
	final, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	for {
		stage = "TTY terminal exec inspection exchange"
		_, raw, e = g.w.operation(final, podmanExecInspect, result.id, nil)
		if e != nil {
			cause = e
			// Snapshot before g.fail cancels the owner lifetime. A deferred
			// read after fail would misleadingly report our own cancellation.
			switch final.Err() {
			case nil:
				stage += " [context active at refusal]"
			case context.DeadlineExceeded:
				stage += " [context deadline expired at refusal]"
			default:
				stage += " [context cancelled at refusal]"
			}
			return result, nil, g.fail()
		}
		stage = "TTY terminal exec state"
		code, complete, e := podmanExecStateMode(raw, result.id, g.w.cid, argv, true, true, true)
		if e != nil {
			return result, nil, g.fail()
		}
		if complete {
			result.code, result.terminal = code, true
			break
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-final.Done():
			timer.Stop()
			stage = "TTY terminal exec readiness deadline"
			return result, nil, g.fail()
		case <-timer.C:
		}
	}
	stage = "TTY terminal original native gate"
	if g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	stage = "TTY terminal acknowledgement publication"
	if g.publishLive(ctx, "exec-terminal-ack", "") != nil {
		return result, nil, g.fail()
	}
	stage = "TTY post-acknowledgement original native gate"
	if g.native(ctx, false) != nil {
		return result, nil, g.fail()
	}
	stage = "TTY terminal exit-code bound"
	if result.code >= 125 {
		policy := &podmanRejectedTerminal{id: result.id, code: result.code, tty: true}
		if !rejectedPodmanTTYTerminal(result, policy) {
			return result, nil, g.fail()
		}
		// All original IO/resize actors joined, terminal restoration and the
		// genuine terminal ACK/post-native gates succeeded while mu stayed held.
		// Keep execBlocked sticky; this capability permits destruction only.
		cleanup, e := g.rejectedWorkCleanupLocked(ownerCtx, ctx)
		if e != nil {
			return result, nil, e
		}
		return podmanExecResult{}, cleanup, policy
	}
	g.w.execBlocked = false
	return result, nil, nil
}
