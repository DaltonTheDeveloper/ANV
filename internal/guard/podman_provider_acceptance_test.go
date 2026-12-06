package guard

// Test-only actual native forward-order probe. Every connection is the same
// socket authenticated by api.dial; this tee is neither a proxy nor a substitute
// runtime. Only synthetic fixtures call it. No body/error text is serialized.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type providerPrefix struct {
	Count     int    `json:"record_count"`
	Kind      string `json:"tail_kind"`
	SHA       string `json:"tail_sha256"`
	Phase     string `json:"phase"`
	Pending   string `json:"pending"`
	Execution string `json:"execution_id"`
	Valid     bool   `json:"valid"`
}

// Read disk independently of mutable j.records/state. This may run on the HTTP
// writer goroutine while its serialized owner waits for the request response.
func fixtureProviderPrefix(root *os.Root, intent v2Intent) providerPrefix {
	f, e := root.Open(".")
	if e != nil {
		return providerPrefix{}
	}
	entries, e := f.ReadDir(-1)
	f.Close()
	if e != nil || len(entries) > v2RecordCount+2 {
		return providerPrefix{}
	}
	prefix := intent.Binding.Transaction + ".podman-v2."
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if name == ".anv-runtime-state" || name == intent.Binding.Transaction+".lease" {
			continue
		}
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".json") {
			return providerPrefix{}
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var state v2JournalState
	previous, digest := "", ""
	last := v2Record{}
	for n, name := range names {
		if name != fmt.Sprintf("%s%03d.json", prefix, n) {
			return providerPrefix{}
		}
		raw, id, e := v2Read(root, name, v2NativeRecordLimit)
		if e != nil {
			return providerPrefix{}
		}
		r, e := parseV2Record(raw, id, n, previous, digest)
		if e != nil || n == 0 && (r.Intent == nil || *r.Intent != intent) {
			return providerPrefix{}
		}
		state, e = applyV2Record(state, r, intent.Binding)
		if e != nil {
			return providerPrefix{}
		}
		previous, digest, last = id, serviceDigest(raw), r
	}
	return providerPrefix{Count: len(names), Kind: last.Kind, SHA: digest, Phase: state.phase, Pending: state.pending, Execution: state.execution, Valid: len(names) > 1 && state.provider}
}

type providerTraceEvent struct {
	Stage      string         `json:"stage"`
	Connection int            `json:"connection,omitempty"`
	Prefix     providerPrefix `json:"prefix"`
	Method     string         `json:"method,omitempty"`
	Resource   string         `json:"resource,omitempty"`
	Status     int            `json:"status,omitempty"`
}

type providerTrace struct {
	mu          sync.Mutex
	events      []providerTraceEvent
	root        *os.Root
	intent      v2Intent
	connections int
}

func (p *providerTrace) add(event providerTraceEvent) {
	p.mu.Lock()
	p.events = append(p.events, event)
	p.mu.Unlock()
}

func (p *providerTrace) snapshot() []providerTraceEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]providerTraceEvent(nil), p.events...)
}

func (p *providerTrace) journal(j *v2Journal) {
	old := j.ops
	j.ops.sync = func(f *os.File) error {
		e := old.sync(f)
		if e == nil {
			p.add(providerTraceEvent{Stage: "file-sync", Prefix: fixtureProviderPrefix(p.root, p.intent)})
		}
		return e
	}
	j.ops.close = func(f *os.File) error {
		e := old.close(f)
		if e == nil {
			p.add(providerTraceEvent{Stage: "file-close", Prefix: fixtureProviderPrefix(p.root, p.intent)})
		}
		return e
	}
	j.ops.directory = func(root *os.Root) error {
		e := old.directory(root)
		if e == nil {
			p.add(providerTraceEvent{Stage: "directory-sync", Prefix: fixtureProviderPrefix(p.root, p.intent)})
		}
		return e
	}
}

type providerTraceConn struct {
	net.Conn
	trace         *providerTrace
	mu            sync.Mutex
	request       []byte
	response      []byte
	prefix        providerPrefix
	started       bool
	logged        bool
	status        int
	requestLogged bool
	id            int
}

func (c *providerTraceConn) logLocked() {
	if !c.requestLogged && bytes.Contains(c.request, []byte("\r\n\r\n")) {
		r, e := http.ReadRequest(bufio.NewReader(bytes.NewReader(c.request)))
		if e == nil {
			c.trace.add(providerTraceEvent{Stage: "request-write", Connection: c.id, Prefix: c.prefix, Method: r.Method, Resource: r.URL.RequestURI()})
			c.requestLogged = true
		}
	}
	if c.requestLogged && !c.logged && c.status != 0 {
		c.trace.add(providerTraceEvent{Stage: "response-header", Connection: c.id, Prefix: c.prefix, Status: c.status})
		c.logged = true
	}
}

func (c *providerTraceConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if len(b) > 0 && !c.started {
		c.started = true
		c.prefix = fixtureProviderPrefix(c.trace.root, c.trace.intent)
	}
	if remaining := 16384 - len(c.request); remaining > 0 {
		if remaining > len(b) {
			remaining = len(b)
		}
		c.request = append(c.request, b[:remaining]...)
	}
	c.logLocked()
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *providerTraceConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.mu.Lock()
	if remaining := 32768 - len(c.response); remaining > 0 {
		if remaining > n {
			remaining = n
		}
		c.response = append(c.response, b[:remaining]...)
	}
	if c.status == 0 && bytes.Contains(c.response, []byte("\r\n\r\n")) {
		response, parseError := http.ReadResponse(bufio.NewReader(bytes.NewReader(c.response)), nil)
		if parseError == nil {
			c.status = response.StatusCode
		}
	}
	c.logLocked()
	c.mu.Unlock()
	return n, e
}

func (c *providerTraceConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return Err
}

func TestJournaledPodmanTracePrefixAndForwarding(t *testing.T) {
	_, j := v2ProviderMetadata(t)
	p := &providerTrace{root: j.base.root, intent: j.intent}
	prefix := fixtureProviderPrefix(p.root, p.intent)
	if !prefix.Valid || prefix.Count != 8 || prefix.Kind != "start-ack-native" || prefix.SHA != serviceDigest(j.records[7]) {
		t.Fatal("independent prefix snapshot")
	}
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		r, e := http.ReadRequest(bufio.NewReader(server))
		if e != nil {
			done <- e
			return
		}
		_, e = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if e == nil {
			_, e = io.WriteString(server, operationResponse(201, `{"Id":"`+strings.Repeat("d", 64)+`"}`))
		}
		done <- e
	}()
	dial := func(context.Context, string, string) (net.Conn, error) {
		return &providerTraceConn{Conn: client, trace: p, id: 1}, nil
	}
	status, _, e := podmanOperation(context.Background(), podmanExecCreate, strings.Repeat("c", 64), map[string]any{}, dial, func(context.Context) error { return nil })
	if e != nil || status != 201 {
		t.Fatal("same-connection forwarding", e)
	}
	if e := <-done; e != nil {
		t.Fatal("server", e)
	}
	events := p.snapshot()
	if len(events) != 2 || events[0].Stage != "request-write" || events[0].Connection != 1 || events[0].Method != "POST" || events[0].Resource != "/v4.9.3/libpod/containers/"+strings.Repeat("c", 64)+"/exec" || events[1].Stage != "response-header" || events[1].Status != 201 || events[1].Connection != 1 || events[0].Prefix != prefix || events[1].Prefix != prefix {
		t.Fatal("bounded wire event trace")
	}
	if j.base.root.WriteFile("foreign-capture-control", []byte("synthetic"), 0600) != nil || fixtureProviderPrefix(p.root, p.intent).Valid {
		t.Fatal("unqualified prefix trace accepted")
	}
}

func fixtureJournaledForward(t *testing.T, ctx context.Context, a *podmanAPI, image, originalTX string) map[string]any {
	t.Helper()
	tx := serviceDigest([]byte("ANV-FORWARD-PROTOTYPE-1/" + originalTX))[:32]
	if tx == originalTX {
		t.Fatal("forward prototype transaction collision")
	}
	directory := filepath.Join(t.TempDir(), "forward-prototype")
	if InitRuntimeState(directory) != nil {
		t.Fatal("forward private state")
	}
	g, e := newJournaledPodman(ctx, a, image, tx, directory)
	if e != nil {
		t.Fatal("forward prototype constructor", e)
	}
	defer g.close() // local handles only, even on any later fixture failure
	trace := &providerTrace{root: g.j.base.root, intent: g.j.intent}
	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		// Test temp directories disappear on failure. Preserve only the known
		// published metadata prefix and safe bounded trace before that happens;
		// this diagnostic is not an ACK, provider receipt or cleanup authority.
		var published [][]byte
		for _, raw := range g.j.records {
			published = append(published, append([]byte(nil), raw...))
		}
		diagnostic, _ := json.Marshal(map[string]any{"classification": "INCOMPLETE_FORWARD_PROTOTYPE_DIAGNOSTIC_ONLY", "transaction": tx, "container": g.w.cid, "binding": g.binding, "published_records": published, "trace": trace.snapshot(), "phase": g.j.state.phase, "pending": g.j.state.pending, "failed": g.failed, "closed": g.closed, "fixture_deadline_exceeded": ctx.Err() == context.DeadlineExceeded, "provider_order_qualified": false, "cleanup_authority": false})
		fmt.Println("ANV_PODMAN_FORWARD_PROTOTYPE_FAILURE=" + string(diagnostic))
	}()
	trace.journal(g.j)
	g.w.requestDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, e := a.dial(ctx, network, address)
		if e != nil {
			return nil, e
		}
		trace.mu.Lock()
		trace.connections++
		id := trace.connections
		trace.mu.Unlock()
		return &providerTraceConn{Conn: conn, trace: trace, id: id}, nil
	}
	if e := g.create(ctx); e != nil {
		t.Fatal("actual journaled forward allocations", g.j.state.phase, g.j.state.pending, len(g.j.records), e)
	}
	if e := g.transition(ctx, podmanContainerStart); e != nil {
		t.Fatal("actual journaled forward start", g.j.state.phase, g.j.state.pending, len(g.j.records), e)
	}
	original := g.session
	identity := original.identity
	var commands []map[string]any
	for _, command := range []struct {
		argv []string
		code int
	}{{[]string{"/bin/sh", "-c", "printf 'synthetic forward selected\\n' > selected.txt"}, 0}, {[]string{"/bin/sh", "-c", "exit 1"}, 1}, {[]string{"/bin/sh", "-c", "exit 124"}, 124}} {
		r, e := g.execFinite(ctx, command.argv, nil)
		if e != nil || !r.terminal || r.code != command.code || g.session != original || g.session.identity != identity {
			t.Fatal("actual journaled finite command", command.code, e)
		}
		commands = append(commands, map[string]any{"execution_id": r.id, "exit_code": r.code, "terminal": r.terminal, "wire": r.wire})
	}
	if g.transition(ctx, podmanContainerPause) != nil {
		t.Fatal("actual journaled pause")
	}
	selected, e := g.frozenFile(ctx, "selected.txt")
	if e != nil || string(selected) != "synthetic forward selected\n" || g.session != original {
		t.Fatal("actual journaled selected frozen export", e)
	}
	if g.transition(ctx, podmanContainerUnpause) != nil || g.session != original || g.session.identity != identity {
		t.Fatal("actual journaled unpause/original lifetime")
	}
	var records [][]byte
	for _, raw := range g.j.records {
		records = append(records, append([]byte(nil), raw...))
	}
	if len(records) != 24 || g.j.state.pending != "" || g.j.state.phase != "running" || g.j.state.closing || !g.j.state.provider {
		t.Fatal("actual forward record sequence")
	}
	events := trace.snapshot()
	for _, event := range events {
		if !event.Prefix.Valid || event.Prefix.Count < 2 || event.Prefix.Count > len(records) || event.Prefix.SHA != serviceDigest(records[event.Prefix.Count-1]) {
			t.Fatal("actual wire/durability prefix did not match exact final bytes")
		}
	}
	// The immutable producer never becomes a cleanup client. An explicit fresh
	// fixture administrator borrows only its normal acknowledged receipts after
	// local closure; no unknown producer result is settled by this teardown.
	g.close()
	if !original.closed || !g.j.closed || g.w.remove(ctx) == nil || g.w.removeContainer(ctx) == nil {
		t.Fatal("provider local closure/legacy cleanup refusal")
	}
	admin, e := newPodmanLifecycle(a, image, tx)
	if e != nil || g.failed || !g.w.volumeAcknowledged || !g.w.containerAcknowledged || g.w.execBlocked {
		t.Fatal("separate administrator requires ordinary known receipts")
	}
	admin.cid = g.w.cid
	admin.volumeAttempted, admin.volumeAcknowledged = true, true
	admin.containerAttempted, admin.containerAcknowledged = true, true
	if admin.owned(ctx) != nil || admin.remove(ctx) != nil {
		t.Fatal("separate fixture administrator exact teardown")
	}
	loaded, e := loadV2Journal(directory, g.binding)
	if e != nil {
		t.Fatal("actual forward closed metadata replay", e)
	}
	defer loaded.close()
	if !loaded.recovered || !loaded.state.provider || loaded.append("exec-create-begin", "", nil) == nil || loaded.poisoned {
		t.Fatal("actual forward replay resumed work")
	}
	if again, e := newJournaledPodman(ctx, a, image, tx, directory); e == nil {
		again.close()
		t.Fatal("actual forward transaction reused")
	}
	succeeded = true
	return map[string]any{"classification": "BASIC_FORWARD_ORDER_PROTOTYPE_ONLY", "transaction": tx, "container": g.w.cid, "volume": g.w.volume, "binding": g.binding, "records": records, "trace": events, "commands": commands, "original_identity": identity, "same_original_session": true, "selected_export_verified": true, "local_handles_closed": true, "legacy_cleanup_refused": true, "reopened_forward_refused": true, "transaction_reuse_refused": true, "administrator_exact_teardown": true, "administrator_scope": "separate-fixture-normal-acknowledged-receipts-only", "producer_cleanup_requests": 0, "provider_order_qualified": false, "full_fault_matrix_qualified": false, "action_barrier": false, "provider_recovery": false, "workspace_admission": false}
}

func TestPodmanJournaledForward(t *testing.T) {
	profile, image, transaction := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_OPERATIONS_IMAGE"), os.Getenv("ANV_PODMAN_OPERATIONS_TRANSACTION")
	if image == "" && transaction == "" {
		t.Skip("actual controlled forward prototype fixture required")
	}
	if profile == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		t.Fatal("incomplete actual forward fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal("independent forward selected service", e)
	}
	defer a.close()
	result := fixtureJournaledForward(t, ctx, a, image, transaction)
	b, e := json.Marshal(result)
	if e != nil {
		t.Fatal("forward prototype report", e)
	}
	fmt.Println("ANV_PODMAN_FORWARD_PROTOTYPE_OBSERVATION=" + string(b))
}
