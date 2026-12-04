package guard

// Closed test plan and same-connection receipt observer. Never action authority
// for product code, and never a proxy or replacement native service.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type publicationCase struct {
	kind              string
	index, posts      int
	execution, paused bool
	prePause          bool
}

func publicationPlan(name string) (publicationCase, bool) {
	mode, kind, ok := strings.Cut(name, ":")
	if !ok || mode != "directory-error" && mode != "cancel" {
		return publicationCase{}, false
	}
	for _, p := range []publicationCase{
		{"exec-create-begin", 8, 3, true, false, false},
		{"exec-create-ack", 9, 4, true, false, false},
		{"exec-start-begin", 10, 4, true, false, false},
		{"exec-terminal-ack", 11, 5, true, false, false},
		{"pause-begin", 8, 3, false, false, false},
		{"pause-ack", 9, 4, false, true, false},
		{"unpause-begin", 10, 4, false, true, true},
		{"unpause-ack", 11, 5, false, false, true},
	} {
		if kind == p.kind {
			return p, true
		}
	}
	return publicationCase{}, false
}

type publicationCreateReceipt struct {
	Connection int    `json:"connection"`
	CID        string `json:"container_id"`
	ID         string `json:"execution_id"`
	Body       []byte `json:"body"`
}
type publicationStreamReceipt struct {
	Connection int    `json:"connection"`
	ID         string `json:"execution_id"`
	Response   []byte `json:"response"`
	Bytes      int    `json:"response_bytes"`
	EOF        bool   `json:"observed_eof"`
}

func publicationArgv() []string {
	return []string{"/bin/sh", "-c", "printf 'synthetic publication stdout\\n'; printf 'synthetic publication stderr\\n' >&2; exit 0"}
}

type publicationWireStats struct {
	Dials    int                        `json:"dial_attempts"`
	Writes   map[int]int                `json:"nonempty_write_calls"`
	Bytes    map[int]int                `json:"attempted_write_bytes"`
	Returned map[int]int                `json:"returned_write_bytes"`
	Failed   bool                       `json:"write_error"`
	Receipts []publicationCreateReceipt `json:"exec_create_receipts"`
	Streams  []publicationStreamReceipt `json:"terminal_stream_receipts"`
}
type publicationWire struct {
	mu sync.Mutex
	v  publicationWireStats
}

func newPublicationWire() *publicationWire {
	return &publicationWire{v: publicationWireStats{Writes: map[int]int{}, Bytes: map[int]int{}, Returned: map[int]int{}, Receipts: []publicationCreateReceipt{}, Streams: []publicationStreamReceipt{}}}
}
func (w *publicationWire) snapshot() publicationWireStats {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Deep-copy through bounded test metadata; never share mutable maps/slices.
	b, _ := json.Marshal(w.v)
	var copy publicationWireStats
	json.Unmarshal(b, &copy)
	return copy
}

type publicationConn struct {
	*providerTraceConn
	wire      *publicationWire
	seenEOF   bool // protected by providerTraceConn.mu
	readBytes int
}

func (c *publicationConn) Write(b []byte) (int, error) {
	if len(b) > 0 {
		c.wire.mu.Lock()
		c.wire.v.Writes[c.id]++
		c.wire.v.Bytes[c.id] += len(b)
		c.wire.mu.Unlock()
	}
	n, e := c.providerTraceConn.Write(b)
	if len(b) > 0 {
		c.wire.mu.Lock()
		c.wire.v.Returned[c.id] += n
		c.wire.v.Failed = c.wire.v.Failed || e != nil || n != len(b)
		c.wire.mu.Unlock()
	}
	return n, e
}

func (c *publicationConn) capture() {
	c.mu.Lock()
	request := append([]byte(nil), c.request...)
	response := append([]byte(nil), c.response...)
	seenEOF := c.seenEOF
	readBytes := c.readBytes
	c.mu.Unlock()
	if len(response) != readBytes {
		return
	} // Never qualify a silently capped prefix.
	r, e := http.ReadRequest(bufio.NewReader(bytes.NewReader(request)))
	if e != nil {
		return
	}
	defer r.Body.Close()
	const prefix = "/v4.9.3/libpod/containers/"
	resource := r.URL.RequestURI()
	if r.Method == "POST" && strings.HasPrefix(resource, "/v4.9.3/libpod/exec/") && strings.HasSuffix(resource, "/start") {
		id := strings.TrimSuffix(strings.TrimPrefix(resource, "/v4.9.3/libpod/exec/"), "/start")
		if !regexpContainerID(id) || !seenEOF {
			return
		}
		reader := bufio.NewReader(bytes.NewReader(response))
		result, e := http.ReadResponse(reader, r)
		if e != nil {
			return
		}
		defer result.Body.Close()
		if _, e := execWireHeader(result); e != nil {
			return
		}
		out, stderr, e := readExecFrames(context.Background(), reader)
		if e != nil || string(out) != "synthetic publication stdout\n" || string(stderr) != "synthetic publication stderr\n" {
			return
		}
		c.wire.mu.Lock()
		defer c.wire.mu.Unlock()
		for _, old := range c.wire.v.Streams {
			if old.Connection == c.id {
				return
			}
		}
		c.wire.v.Streams = append(c.wire.v.Streams, publicationStreamReceipt{c.id, id, response, readBytes, seenEOF})
		return
	}
	if r.Method != "POST" || !strings.HasPrefix(resource, prefix) || !strings.HasSuffix(resource, "/exec") {
		return
	}
	cid := strings.TrimSuffix(strings.TrimPrefix(resource, prefix), "/exec")
	if !regexpContainerID(cid) {
		return
	}
	reader := bufio.NewReader(bytes.NewReader(response))
	result, e := http.ReadResponse(reader, r)
	if e != nil || result.StatusCode != 201 || result.Header.Get("Content-Encoding") != "" {
		return
	}
	defer result.Body.Close()
	if result.ContentLength < 0 && len(result.TransferEncoding) == 0 && !seenEOF {
		return // A bytes.Reader EOF is not an actual close-delimited wire EOF.
	}
	body, e := io.ReadAll(io.LimitReader(result.Body, 1025))
	if e != nil || len(body) > 1024 || podmanCandidateCID(body) == "" {
		return // An incomplete/ambiguous response never becomes a receipt.
	}
	if _, e := reader.Peek(1); e != io.EOF {
		return
	}
	c.wire.mu.Lock()
	defer c.wire.mu.Unlock()
	for _, old := range c.wire.v.Receipts {
		if old.Connection == c.id {
			return
		}
	}
	c.wire.v.Receipts = append(c.wire.v.Receipts, publicationCreateReceipt{c.id, cid, podmanCandidateCID(body), body})
}
func (c *publicationConn) Read(b []byte) (int, error) {
	n, e := c.providerTraceConn.Read(b)
	c.mu.Lock()
	c.readBytes += n
	if e == io.EOF {
		c.seenEOF = true
	}
	c.mu.Unlock()
	c.capture()
	return n, e
}

func TestPublicationMatrixTerminalReceiptEOFAndBounds(t *testing.T) {
	_, j := v2ProviderMetadata(t)
	id := strings.Repeat("d", 64)
	frames := append(execFrame(1, []byte("synthetic publication stdout\n")), execFrame(2, []byte("synthetic publication stderr\n"))...)
	valid := execUpgrade(frames)
	var capped []byte
	for padding := 0; padding < 8; padding++ {
		prefix := []byte(strings.Replace(string(valid), "Connection: Upgrade\r\n", "Connection: Upgrade\r\nX-Pad: "+strings.Repeat("x", padding)+"\r\n", 1))
		if (32768-len(prefix))%8 == 0 {
			capped = append(prefix, bytes.Repeat(execFrame(1, nil), (32768-len(prefix))/8)...)
			break
		}
	}
	if len(capped) != 32768 {
		t.Fatal("aligned complete prefix control")
	}
	for _, name := range []string{"valid", "truncated", "capped-prefix"} {
		t.Run(name, func(t *testing.T) {
			data := valid
			if name == "truncated" {
				data = valid[:len(valid)-1]
			}
			if name == "capped-prefix" {
				data = append(append([]byte(nil), capped...), execFrame(1, nil)...)
			}
			client, server := net.Pipe()
			wire := newPublicationWire()
			trace := &providerTrace{root: j.base.root, intent: j.intent}
			c := &publicationConn{providerTraceConn: &providerTraceConn{Conn: client, trace: trace, id: 1}, wire: wire}
			defer c.Close()
			release := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer server.Close()
				defer close(done)
				r, e := http.ReadRequest(bufio.NewReader(server))
				if e == nil {
					r.Body.Close()
					server.Write(data)
				}
				<-release
			}()
			request := "POST /v4.9.3/libpod/exec/" + id + "/start HTTP/1.1\r\nHost: anv.invalid\r\nContent-Length: 0\r\n\r\n"
			if _, e := io.WriteString(c, request); e != nil {
				t.Fatal(e)
			}
			read := make([]byte, len(data))
			if _, e := io.ReadFull(c, read); e != nil || !bytes.Equal(read, data) {
				t.Fatal("stream observer changed bytes", e)
			}
			if len(wire.snapshot().Streams) != 0 {
				t.Fatal("memory EOF substituted for actual stream EOF")
			}
			close(release)
			var one [1]byte
			if _, e := c.Read(one[:]); e != io.EOF {
				t.Fatal(e)
			}
			<-done
			v := wire.snapshot()
			if (len(v.Streams) == 1) != (name == "valid") {
				t.Fatal("terminal receipt completeness/bounds", name)
			}
			if name == "valid" && (!v.Streams[0].EOF || v.Streams[0].Bytes != len(data) || !bytes.Equal(v.Streams[0].Response, data)) {
				t.Fatal("actual whole stream association")
			}
		})
	}
}
func (c *publicationConn) Close() error {
	c.capture()
	return c.Conn.Close()
}

func TestPublicationMatrixClosedPlan(t *testing.T) {
	kinds := []string{"exec-create-begin", "exec-create-ack", "exec-start-begin", "exec-terminal-ack", "pause-begin", "pause-ack", "unpause-begin", "unpause-ack"}
	for _, mode := range []string{"directory-error", "cancel"} {
		for n, kind := range kinds {
			p, ok := publicationPlan(mode + ":" + kind)
			if !ok || p.kind != kind || p.index != 8+n%4 || p.posts != []int{3, 4, 4, 5, 3, 4, 4, 5}[n] || p.execution != (n < 4) || p.paused != (n == 5 || n == 6) || p.prePause != (n >= 6) || !livePublicationKind(kind) {
				t.Fatal("closed16case plan", mode, kind)
			}
		}
	}
	for _, name := range []string{"", "cancel", "error:pause-ack", "cancel:start-ack-native", "cancel:done", "cancel:exec-terminal-ack:extra"} {
		if _, ok := publicationPlan(name); ok {
			t.Fatal("unlisted matrix case")
		}
	}
}

func TestPublicationMatrixReceiptAndPartialWrite(t *testing.T) {
	_, journal := v2ProviderMetadata(t)
	cid, id := strings.Repeat("c", 64), strings.Repeat("d", 64)
	for _, framing := range []string{"length", "chunked", "close", "truncated", "malformed"} {
		t.Run(framing, func(t *testing.T) {
			client, server := net.Pipe()
			wire := newPublicationWire()
			wire.v.Dials = 1
			trace := &providerTrace{root: journal.base.root, intent: journal.intent}
			c := &publicationConn{providerTraceConn: &providerTraceConn{Conn: client, trace: trace, id: 1}, wire: wire}
			defer c.Close()
			body := `{"Id":"` + id + `"}`
			response := "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
			switch framing {
			case "length":
				response += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
			case "chunked":
				response += fmt.Sprintf("Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(body), body)
			case "close":
				response += "Connection: close\r\n\r\n" + body
			case "truncated":
				response += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body)+10, body)
			case "malformed":
				response += "Content-Length: 2\r\n\r\n{}"
			}
			release := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				r, e := http.ReadRequest(bufio.NewReader(server))
				if e == nil {
					_, e = io.Copy(io.Discard, r.Body)
					r.Body.Close()
				}
				if e == nil {
					_, e = io.WriteString(server, response)
				}
				if framing == "close" {
					<-release
				}
				done <- e
			}()
			request := "POST /v4.9.3/libpod/containers/" + cid + "/exec HTTP/1.1\r\nHost: anv.invalid\r\nContent-Length: 0\r\n\r\n"
			if _, e := io.WriteString(c, request); e != nil {
				t.Fatal(e)
			}
			var first [4096]byte
			n, e := c.Read(first[:])
			if e != nil || string(first[:n]) != response {
				t.Fatal("observer changed actual bytes", n, e)
			}
			if framing == "close" {
				if len(wire.snapshot().Receipts) != 0 {
					t.Fatal("in-memory EOF substituted for actual wire EOF")
				}
				close(release)
			}
			if _, e := c.Read(first[:]); e != io.EOF {
				t.Fatal("actual EOF", e)
			}
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			v := wire.snapshot()
			valid := framing == "length" || framing == "chunked" || framing == "close"
			if (len(v.Receipts) == 1) != valid || len(v.Writes) != 1 || v.Bytes[1] != len(request) || v.Returned[1] != len(request) || v.Failed {
				t.Fatal("receipt/framing/count classification", framing)
			}
			if valid && (v.Receipts[0].CID != cid || v.Receipts[0].ID != id || string(v.Receipts[0].Body) != body) {
				t.Fatal("actual receipt association")
			}
		})
	}
	client, server := net.Pipe()
	defer server.Close()
	wire := newPublicationWire()
	wire.v.Dials = 1
	trace := &providerTrace{root: journal.base.root, intent: journal.intent}
	c := &publicationConn{providerTraceConn: &providerTraceConn{Conn: client, trace: trace, id: 1}, wire: wire}
	defer c.Close()
	done := make(chan struct{})
	go func() { var b [4]byte; io.ReadFull(server, b[:]); close(done) }()
	if _, e := c.Write([]byte("POST")); e != nil {
		t.Fatal(e)
	}
	<-done
	if len(trace.snapshot()) != 0 || wire.snapshot().Writes[1] != 1 || wire.snapshot().Dials != 1 {
		t.Fatal("partial header write disappeared from attempted-dispatch accounting")
	}
}
