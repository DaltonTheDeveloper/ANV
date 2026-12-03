package guard

// Finite in-memory input/output only. This is an internal non-PTY capability,
// not interactive Work admission, arbitrary io.Reader borrowing or auth input.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const execCaptureLimit = 16 << 20
const execDetachKeys = "ctrl-p,ctrl-q"

type podmanExecSpec struct {
	AttachStdin  bool
	AttachStdout bool
	AttachStderr bool
	DetachKeys   string
	Tty          bool
	Env          []string
	Cmd          []string
	Privileged   bool
	User         string
	WorkingDir   string
}
type podmanExecWire struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Upgrade     string `json:"upgrade"`
	Connection  string `json:"connection"`
}
type podmanExecResult struct {
	id, candidate string
	out, stderr   []byte
	code          int
	terminal      bool
	wire          podmanExecWire
}

// Created only at the final reviewed-range refusal after real terminal
// inspection, joined IO, native checks and a successful terminal gate.
type podmanRejectedTerminal struct {
	id   string
	code int
	tty  bool
}

func (*podmanRejectedTerminal) Error() string {
	return "guard refused: exec status outside reviewed agent range"
}
func (*podmanRejectedTerminal) Unwrap() error { return Err }

func rejectedPodmanTerminal(result podmanExecResult, err error) bool {
	return rejectedPodmanTerminalMode(result, err, false)
}

func rejectedPodmanTTYTerminal(result podmanExecResult, err error) bool {
	return rejectedPodmanTerminalMode(result, err, true) && len(result.out) == 0 && len(result.stderr) == 0
}

func rejectedPodmanTerminalMode(result podmanExecResult, err error, tty bool) bool {
	var rejected *podmanRejectedTerminal
	upgrade := "application/vnd.docker.multiplexed-stream"
	if tty {
		upgrade = "application/vnd.docker.raw-stream"
	}
	return !errors.Is(err, errPodmanMutationUnknown) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && errors.As(err, &rejected) && rejected != nil && rejected.tty == tty && result.terminal && result.code >= 125 && result.code <= 255 && rejected.code == result.code && regexpContainerID(result.id) && rejected.id == result.id && result.candidate == result.id && result.wire.Status == 101 && result.wire.ContentType == "tcp" && result.wire.Upgrade == upgrade && strings.EqualFold(result.wire.Connection, "Upgrade")
}

func validExecInput(argv []string, input []byte) bool {
	if len(argv) == 0 || len(argv) > 128 || !strings.HasPrefix(argv[0], "/") || len(input) > execCaptureLimit || bytes.Contains(input, []byte{16}) {
		return false
	}
	size := 0
	for _, s := range argv {
		if strings.ContainsRune(s, 0) {
			return false
		}
		size += len(s)
	}
	return size <= 16384
}
func orderedExecArgs(raw any, want []string) bool {
	if len(want) == 0 && raw == nil {
		return true
	}
	v, ok := raw.([]any)
	if !ok || len(v) != len(want) {
		return false
	}
	for i, s := range want {
		if v[i] != s {
			return false
		}
	}
	return true
}

// stopped is false before acknowledged start, true only after a valid stream.
// CanRemove comes from ExecStateStopped, not the stale struct field comment.
func podmanExecState(raw []byte, id, cid string, argv []string, stdin, stopped bool) (int, bool, error) {
	return podmanExecStateMode(raw, id, cid, argv, stdin, stopped, false)
}

func podmanExecStateMode(raw []byte, id, cid string, argv []string, stdin, stopped, tty bool) (int, bool, error) {
	v, e := podmanJSON(raw)
	m := podmanObject(v)
	if e != nil || !regexpContainerID(id) || !regexpContainerID(cid) || len(argv) == 0 || !podmanFields(m, map[string]any{"ID": id, "ContainerID": cid, "DetachKeys": execDetachKeys, "OpenStdin": stdin, "OpenStdout": true, "OpenStderr": true}) {
		return 0, false, Err
	}
	p := podmanObject(m["ProcessConfig"])
	arguments, present := p["arguments"]
	if !present || !podmanFields(p, map[string]any{"entrypoint": argv[0], "privileged": false, "tty": tty, "user": "65534:65534"}) || !orderedExecArgs(arguments, argv[1:]) {
		return 0, false, Err
	}
	code, ok := m["ExitCode"].(json.Number)
	if !ok {
		return 0, false, Err
	}
	n, e := strconv.Atoi(string(code))
	if e != nil || n < 0 || n > 255 || strconv.Itoa(n) != string(code) {
		return 0, false, Err
	}
	pid, ok := m["Pid"].(json.Number)
	if !ok {
		return 0, false, Err
	}
	pidNumber, e := strconv.Atoi(string(pid))
	if e != nil || pidNumber < 0 || strconv.Itoa(pidNumber) != string(pid) {
		return 0, false, Err
	}
	running, rok := m["Running"].(bool)
	removable, cok := m["CanRemove"].(bool)
	if !rok || !cok {
		return 0, false, Err
	}
	if !stopped {
		if running || removable || pidNumber != 0 || n != 0 {
			return 0, false, Err
		}
		return 0, false, nil
	}
	if !running && removable && pidNumber == 0 {
		return n, true, nil
	}
	if removable || running && pidNumber == 0 || !running && pidNumber != 0 {
		return 0, false, Err
	}
	return 0, false, nil
}

type execHeaderReader struct {
	conn      net.Conn
	remaining int
	stream    bool
}

func (r *execHeaderReader) Read(p []byte) (int, error) {
	if !r.stream {
		if r.remaining == 0 {
			return 0, Err
		}
		if len(p) > r.remaining {
			p = p[:r.remaining]
		}
	}
	n, e := r.conn.Read(p)
	if !r.stream {
		r.remaining -= n
	}
	return n, e
}
func execWireHeader(response *http.Response) (podmanExecWire, error) {
	return execWireHeaderMode(response, false)
}

func execWireHeaderMode(response *http.Response, tty bool) (podmanExecWire, error) {
	w := podmanExecWire{Status: response.StatusCode, ContentType: response.Header.Get("Content-Type"), Upgrade: response.Header.Get("Upgrade"), Connection: response.Header.Get("Connection")}
	if response.StatusCode != 101 || response.ProtoMajor != 1 || response.ProtoMinor != 1 || len(response.TransferEncoding) != 0 {
		return w, Err
	}
	for _, key := range []string{"Content-Type", "Upgrade", "Connection"} {
		if len(response.Header.Values(key)) != 1 {
			return w, Err
		}
	}
	for _, key := range []string{"Content-Encoding", "Content-Length"} {
		if len(response.Header.Values(key)) != 0 {
			return w, Err
		}
	}
	// Pinned v4.9.3 source swaps these two header values. Actual native
	// acceptance must qualify this exact schema; no generic upgrade fallback.
	expected := "application/vnd.docker.multiplexed-stream"
	if tty {
		expected = "application/vnd.docker.raw-stream"
	}
	if w.ContentType != "tcp" || w.Upgrade != expected || !strings.EqualFold(w.Connection, "Upgrade") {
		return w, Err
	}
	return w, nil
}
func readExecFrames(ctx context.Context, r io.Reader) ([]byte, []byte, error) {
	var out, stderr bytes.Buffer
	var header [8]byte
	for count := 0; count < 65536; count++ {
		if ctx.Err() != nil {
			return nil, nil, Err
		}
		n, e := io.ReadFull(r, header[:])
		if e == io.EOF && n == 0 {
			return out.Bytes(), stderr.Bytes(), nil
		}
		if e != nil {
			return nil, nil, Err
		}
		if header[1] != 0 || header[2] != 0 || header[3] != 0 || (header[0] != 1 && header[0] != 2) {
			return nil, nil, Err
		}
		size := binary.BigEndian.Uint32(header[4:])
		if size > 1<<20 || uint64(size) > uint64(execCaptureLimit-out.Len()-stderr.Len()) {
			return nil, nil, Err
		}
		var target io.Writer = &out
		if header[0] == 2 {
			target = &stderr
		}
		if _, e := io.CopyN(target, r, int64(size)); e != nil {
			return nil, nil, Err
		}
	}
	return nil, nil, Err
}

// Own only the authenticated socket and finite byte-slice pump. Cancellation
// closes that socket and joins both pumps; no borrowed file/reader is touched.
func podmanExecAttach(ctx context.Context, id string, input []byte, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) (podmanExecWire, []byte, []byte, error) {
	if !regexpContainerID(id) || len(input) > execCaptureLimit || bytes.Contains(input, []byte{16}) || ctx.Err() != nil || current(ctx) != nil {
		return podmanExecWire{}, nil, nil, Err
	}
	session, stopSession := context.WithTimeout(ctx, time.Hour)
	defer stopSession()
	conn, e := dial(session, "unix", "")
	if e != nil {
		return podmanExecWire{}, nil, nil, Err
	}
	defer conn.Close()
	cw, ok := conn.(interface{ CloseWrite() error })
	if len(input) > 0 && !ok {
		return podmanExecWire{}, nil, nil, Err
	}
	stop, watchDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-session.Done():
			conn.Close()
		case <-stop:
		}
	}()
	defer func() { close(stop); conn.Close(); <-watchDone }()
	if conn.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return podmanExecWire{}, nil, nil, Err
	}
	body := []byte(`{"Detach":false,"Tty":false}`)
	req, e := http.NewRequest("POST", "http://anv.invalid/v4.9.3/libpod/exec/"+id+"/start", bytes.NewReader(body))
	if e != nil {
		return podmanExecWire{}, nil, nil, Err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	if req.Write(conn) != nil {
		return podmanExecWire{}, nil, nil, errPodmanMutationUnknown
	}
	headerReader := &execHeaderReader{conn: conn, remaining: 16384}
	buffer := bufio.NewReader(headerReader)
	response, e := http.ReadResponse(buffer, req)
	if e != nil {
		return podmanExecWire{}, nil, nil, errPodmanMutationUnknown
	}
	wire, e := execWireHeader(response)
	if e != nil {
		return wire, nil, nil, errPodmanMutationUnknown
	}
	headerReader.stream = true
	if conn.SetDeadline(time.Time{}) != nil || current(session) != nil {
		return wire, nil, nil, errPodmanMutationUnknown
	}
	var pump chan error
	if len(input) > 0 {
		pump = make(chan error, 1)
		go func() {
			_, e := io.Copy(conn, bytes.NewReader(input))
			if e == nil {
				e = cw.CloseWrite()
			}
			pump <- e
		}()
	}
	out, stderr, e := readExecFrames(session, buffer)
	var inputErr error
	if pump != nil {
		if e != nil {
			conn.Close()
		} else if conn.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
			conn.Close()
		}
		inputErr = <-pump
	}
	conn.Close()
	if e != nil || inputErr != nil || session.Err() != nil || current(session) != nil {
		return wire, nil, nil, errPodmanMutationUnknown
	}
	return wire, out, stderr, nil
}

type podmanExecGates struct {
	create   func() error
	created  func(string) error
	start    func(string) error
	terminal func(string) error
}

func (w *podmanLifecycle) execFinite(ctx context.Context, argv []string, input []byte) (podmanExecResult, error) {
	if w.journaled {
		return podmanExecResult{}, Err
	}
	return w.execFiniteGated(ctx, argv, input, nil, nil)
}

func (w *podmanLifecycle) execFiniteGated(ctx context.Context, argv []string, input []byte, held *kernelSession, gates *podmanExecGates) (result podmanExecResult, err error) {
	stage := "finite exec gate configuration"
	defer func() {
		if err != nil {
			err = podmanClosedFailure(err, stage)
		}
	}()
	if w.journaled && (held == nil || gates == nil) || !w.journaled && (held != nil || gates != nil) || gates != nil && (gates.create == nil || gates.created == nil || gates.start == nil || gates.terminal == nil) {
		return result, Err
	}
	stage = "finite exec input/ownership admission"
	if !validExecInput(argv, input) || w.execBlocked || w.owned(ctx) != nil {
		return result, Err
	}
	workspace := kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: w.transaction}
	session := held
	stage = "finite exec original native session"
	if session == nil {
		_, fresh, e := w.api.holdKernel(ctx, w.cid, workspace, nil, false)
		if e != nil {
			return result, e
		}
		session = fresh
		defer session.close()
	} else {
		if session.api != w.api || session.id != w.cid || session.workspace != workspace {
			return result, Err
		}
		if _, e := session.check(ctx, false); e != nil {
			return result, e
		}
	}
	stage = "finite exec specification"
	stdin := len(input) > 0
	spec := podmanExecSpec{AttachStdin: stdin, AttachStdout: true, AttachStderr: true, DetachKeys: execDetachKeys, Cmd: append([]string{}, argv...), Env: []string{}, User: "65534:65534", WorkingDir: "/work"}
	encoded, encodeErr := json.Marshal(spec)
	if encodeErr != nil || len(encoded) > 16384 {
		return result, Err
	}
	stage = "finite exec create publication gate"
	if gates != nil && gates.create() != nil {
		return result, Err
	}
	w.execBlocked = true
	stage = "finite exec create exchange"
	_, b, e := w.operation(ctx, podmanExecCreate, w.cid, spec)
	result.candidate = podmanCandidateCID(b)
	if e != nil || result.candidate == "" {
		return result, errPodmanMutationUnknown
	}
	result.id = result.candidate
	stage = "finite exec created inspect exchange"
	_, b, e = w.operation(ctx, podmanExecInspect, result.id, nil)
	if e != nil {
		return result, Err
	}
	stage = "finite exec created metadata policy"
	if _, _, e := podmanExecState(b, result.id, w.cid, argv, stdin, false); e != nil {
		return result, e
	}
	stage = "finite exec created/start publication gates"
	if gates != nil && (gates.created(result.id) != nil || gates.start(result.id) != nil) {
		return result, Err
	}
	stage = "finite exec authenticated attach"
	result.wire, result.out, result.stderr, e = podmanExecAttach(ctx, result.id, input, w.dial, w.api.current)
	if e != nil {
		return result, e
	}
	stage = "finite exec terminal verification"
	terminal, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		_, b, e = w.operation(terminal, podmanExecInspect, result.id, nil)
		if e != nil {
			return result, Err
		}
		code, done, e := podmanExecState(b, result.id, w.cid, argv, stdin, true)
		if e != nil {
			return result, e
		}
		if done {
			result.code = code
			result.terminal = true
			break
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-terminal.Done():
			timer.Stop()
			return result, Err
		case <-timer.C:
		}
	}
	stage = "finite exec final ownership"
	if w.owned(ctx) != nil {
		return result, Err
	}
	stage = "finite exec final native session"
	if _, e = session.check(ctx, false); e != nil {
		return result, e
	}
	stage = "finite exec terminal publication gate"
	if gates != nil && gates.terminal(result.id) != nil {
		return result, Err
	}
	w.execBlocked = false
	stage = "finite exec reviewed status range"
	if result.code >= 125 {
		return result, &podmanRejectedTerminal{id: result.id, code: result.code}
	}
	return result, nil
}
