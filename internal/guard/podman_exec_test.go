package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func execStateFixture(id, cid string, argv []string, stdin, done bool, code int) []byte {
	var args []string
	if len(argv) > 1 {
		args = argv[1:]
	}
	b, _ := json.Marshal(map[string]any{"ID": id, "ContainerID": cid, "DetachKeys": execDetachKeys, "OpenStdin": stdin, "OpenStdout": true, "OpenStderr": true, "Running": false, "CanRemove": done, "Pid": 0, "ExitCode": code, "ProcessConfig": map[string]any{"entrypoint": argv[0], "arguments": args, "user": "65534:65534", "privileged": false, "tty": false}})
	return b
}
func TestPodmanExecRequiresBoundTerminalState(t *testing.T) {
	id, cid := strings.Repeat("a", 64), strings.Repeat("b", 64)
	argv := []string{"/bin/sh", "-c", "exit 1"}
	pre := execStateFixture(id, cid, argv, false, false, 0)
	if _, done, e := podmanExecState(pre, id, cid, argv, false, true); e != nil || done {
		t.Fatal("never-started session treated as terminal", e)
	}
	if _, _, e := podmanExecState(pre, id, cid, argv, false, false); e != nil {
		t.Fatal("pre-start control", e)
	}
	for _, code := range []int{0, 1, 124, 125, 126, 127, 255} {
		b := execStateFixture(id, cid, argv, false, true, code)
		n, done, e := podmanExecState(b, id, cid, argv, false, true)
		if e != nil || !done || n != code {
			t.Fatal("exact terminal control", code, e)
		}
	}
	base := execStateFixture(id, cid, argv, true, true, 0)
	for _, fault := range []string{"id", "container", "exit-missing", "exit-null", "pid-missing", "done-missing", "stdin", "user", "privileged", "tty", "argv-order", "args-missing", "negative-zero"} {
		var m map[string]any
		json.Unmarshal(base, &m)
		p := m["ProcessConfig"].(map[string]any)
		switch fault {
		case "id":
			m["ID"] = cid
		case "container":
			m["ContainerID"] = id
		case "exit-missing":
			delete(m, "ExitCode")
		case "exit-null":
			m["ExitCode"] = nil
		case "pid-missing":
			delete(m, "Pid")
		case "done-missing":
			delete(m, "CanRemove")
		case "stdin":
			m["OpenStdin"] = false
		case "user":
			p["user"] = "0"
		case "privileged":
			p["privileged"] = true
		case "tty":
			p["tty"] = true
		case "argv-order":
			p["arguments"] = []string{"exit 1", "-c"}
		case "args-missing":
			delete(p, "arguments")
		case "negative-zero":
			m["Pid"] = json.Number("-0")
		}
		b, _ := json.Marshal(m)
		if _, _, e := podmanExecState(b, id, cid, argv, true, true); e == nil {
			t.Fatal("invalid terminal accepted", fault)
		}
	}
}
func execFrame(channel byte, data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0] = channel
	binary.BigEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(b[8:], data)
	return b
}
func TestPodmanExecFrameBoundsAndClosure(t *testing.T) {
	valid := append(execFrame(1, []byte("synthetic stdout")), execFrame(2, []byte("Error: ordinary agent stderr"))...)
	out, stderr, e := readExecFrames(context.Background(), bytes.NewReader(valid))
	if e != nil || string(out) != "synthetic stdout" || string(stderr) != "Error: ordinary agent stderr" {
		t.Fatal("frame control", e)
	}
	for n := 1; n < len(execFrame(1, []byte("synthetic"))); n++ {
		if _, _, e := readExecFrames(context.Background(), bytes.NewReader(execFrame(1, []byte("synthetic"))[:n])); e == nil {
			t.Fatal("truncated frame accepted", n)
		}
	}
	for _, b := range [][]byte{execFrame(0, nil), execFrame(3, nil), {1, 1, 0, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 255, 255, 255, 255}, bytes.Repeat(execFrame(1, nil), 65536)} {
		if _, _, e := readExecFrames(context.Background(), bytes.NewReader(b)); e == nil {
			t.Fatal("invalid frame/flood accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, e := readExecFrames(ctx, bytes.NewReader(nil)); e == nil {
		t.Fatal("cancelled stream accepted")
	}
}
func execUpgrade(frames []byte) []byte {
	return append([]byte("HTTP/1.1 101 Switching Protocols\r\nContent-Type: tcp\r\nUpgrade: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\n\r\n"), frames...)
}

// A real loopback socket preserves the normal ability to change a local
// deadline after a peer has sent its complete response and closed. net.Pipe
// instead makes SetDeadline fail as soon as the peer closes, including when
// the entire header/first frame is already buffered. No external connection.
func execWire(t *testing.T, response string, observe func(*http.Request)) (func(context.Context, string, string) (net.Conn, error), *atomic.Int32) {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	count := new(atomic.Int32)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		r, e := http.ReadRequest(bufio.NewReader(conn))
		if e != nil {
			return
		}
		if observe != nil {
			observe(r)
		} else {
			io.Copy(io.Discard, r.Body)
		}
		r.Body.Close()
		io.WriteString(conn, response)
	}()
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		count.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	}, count
}

func TestPodmanExecUpgradeRetainsBufferedFirstFrame(t *testing.T) {
	data := execUpgrade(execFrame(1, []byte("prefetched synthetic")))
	dial, count := execWire(t, string(data), func(r *http.Request) {
		b, e := io.ReadAll(r.Body)
		if e != nil || r.Method != "POST" || !strings.HasSuffix(r.URL.Path, "/start") || string(b) != `{"Detach":false,"Tty":false}` || r.Header.Get("Upgrade") != "tcp" {
			t.Error("start request escaped fixed protocol")
		}
	})
	_, out, _, e := podmanExecAttach(context.Background(), strings.Repeat("a", 64), nil, dial, func(context.Context) error { return nil })
	if e != nil || string(out) != "prefetched synthetic" || count.Load() != 1 {
		t.Fatal("lost first frame or reopened transport", e, string(out), count.Load())
	}
	for _, bad := range []string{strings.Replace(string(data), "Content-Type: tcp", "Content-Type: application/vnd.docker.multiplexed-stream", 1), strings.Replace(string(data), "Connection: Upgrade", "Connection: Upgrade\r\nConnection: Upgrade", 1), strings.Replace(string(data), "101 Switching Protocols", "200 OK", 1), strings.Replace(string(data), "Connection: Upgrade", "Content-Encoding: gzip\r\nConnection: Upgrade", 1), strings.Replace(string(data), "Connection: Upgrade", "X-Large: "+strings.Repeat("x", 20000)+"\r\nConnection: Upgrade", 1)} {
		dial, count := execWire(t, bad, nil)
		if _, _, _, e := podmanExecAttach(context.Background(), strings.Repeat("a", 64), nil, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 1 {
			t.Fatal("unqualified upgrade accepted or replayed", e)
		}
	}
}
func TestPodmanExecCancellationAndInputScope(t *testing.T) {
	for _, input := range [][]byte{{16}, {16, 17}, append([]byte("synthetic"), 16), make([]byte, execCaptureLimit+1)} {
		if validExecInput([]string{"/bin/cat"}, input) {
			t.Fatal("unsupported finite input accepted")
		}
	}
	if !validExecInput([]string{"/bin/cat"}, []byte("synthetic input")) {
		t.Fatal("finite input control")
	}
	accepted := make(chan struct{})
	var dials atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		dials.Add(1)
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			io.WriteString(server, string(execUpgrade(nil)))
			close(accepted)
			var b [1]byte
			server.Read(b[:])
		}()
		return client, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, e := podmanExecAttach(ctx, strings.Repeat("a", 64), nil, dial, func(context.Context) error { return nil })
		done <- e
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("upgrade not accepted")
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled upgrade accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("owned stream did not close/join")
	}
	if dials.Load() != 1 {
		t.Fatal("start replayed")
	}
}

type finiteExecConn struct {
	net.Conn
	half    chan struct{}
	started chan struct{}
	once    sync.Once
}

func (c *finiteExecConn) CloseWrite() error { close(c.half); return nil }
func (c *finiteExecConn) Write(p []byte) (int, error) {
	if c.started != nil && len(p) > 0 && p[0] == 'z' {
		c.once.Do(func() { close(c.started) })
	}
	return c.Conn.Write(p)
}
func TestPodmanFiniteInputHalfCloseAndBlockedPumpCancellation(t *testing.T) {
	input := []byte("synthetic finite input\n")
	half := make(chan struct{})
	serverDone := make(chan error, 1)
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buffer := bufio.NewReader(server)
			r, e := http.ReadRequest(buffer)
			if e != nil {
				serverDone <- e
				return
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			io.WriteString(server, string(execUpgrade(nil)))
			data := make([]byte, len(input))
			_, e = io.ReadFull(buffer, data)
			if e != nil || !bytes.Equal(data, input) {
				serverDone <- Err
				return
			}
			<-half
			_, e = server.Write(execFrame(1, data))
			serverDone <- e
		}()
		return &finiteExecConn{Conn: client, half: half}, nil
	}
	_, out, _, e := podmanExecAttach(context.Background(), strings.Repeat("a", 64), input, dial, func(context.Context) error { return nil })
	if e != nil || !bytes.Equal(out, input) {
		t.Fatal("finite half-close control", e)
	}
	if e := <-serverDone; e != nil {
		t.Fatal(e)
	}
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	dial = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			io.WriteString(server, string(execUpgrade(nil)))
			<-release
		}()
		return &finiteExecConn{Conn: client, half: make(chan struct{}), started: started}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, e := podmanExecAttach(ctx, strings.Repeat("a", 64), bytes.Repeat([]byte("z"), 1<<20), dial, func(context.Context) error { return nil })
		done <- e
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("input pump did not block")
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled input accepted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked finite pump not joined")
	}
}
