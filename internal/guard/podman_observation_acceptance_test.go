package guard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// Disposable fixture recorder only. It forwards the same authenticated socket
// bytes through the production exchange, without adding a product trace hook.
type observationWireCapture struct {
	mu                sync.Mutex
	request, response []byte
	dials             int
}
type observationCapturedConn struct {
	net.Conn
	capture *observationWireCapture
}

func (c *observationCapturedConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.capture.mu.Lock()
	left := 32768 - len(c.capture.response)
	if left > n {
		left = n
	}
	if left > 0 {
		c.capture.response = append(c.capture.response, b[:left]...)
	}
	c.capture.mu.Unlock()
	return n, e
}
func (c *observationCapturedConn) Write(b []byte) (int, error) {
	// Record serialized bytes before forwarding, so a concurrent response cannot
	// race their capture. A successful exchange independently requires the reply.
	c.capture.mu.Lock()
	left := 16384 - len(c.capture.request)
	if left > len(b) {
		left = len(b)
	}
	if left > 0 {
		c.capture.request = append(c.capture.request, b[:left]...)
	}
	c.capture.mu.Unlock()
	return c.Conn.Write(b)
}
func fixtureObservationReader(t *testing.T, a *podmanAPI, trace *[]map[string]any) func(context.Context, podmanOp, string) (int, []byte, error) {
	t.Helper()
	return func(ctx context.Context, op podmanOp, target string) (int, []byte, error) {
		method, resource, _, mutation := podmanEndpoint(op, target)
		if !podmanObservationOperation(op) || method != "GET" || mutation {
			t.Fatal("fixture observer requested a mutation/nonclosed route")
		}
		capture := new(observationWireCapture)
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, e := a.dial(ctx, network, address)
			if e != nil {
				return nil, e
			}
			capture.mu.Lock()
			capture.dials++
			capture.mu.Unlock()
			return &observationCapturedConn{Conn: conn, capture: capture}, nil
		}
		status, raw, e := podmanExchange(ctx, op, target, nil, dial, a.current)
		capture.mu.Lock()
		request := append([]byte(nil), capture.request...)
		response := append([]byte(nil), capture.response...)
		dials := capture.dials
		capture.mu.Unlock()
		row := map[string]any{"method": "GET", "resource": resource, "authenticated_request_dials": dials, "exchange_succeeded": e == nil, "status": status}
		if status == 200 && op == podmanObserveContainerInspect {
			if v, parseErr := podmanJSON(raw); parseErr == nil {
				state := podmanObject(podmanObject(v)["State"])
				// Only known schema enum values are safe diagnostics; no raw error
				// body, message or unqualified string is printed on a failed gate.
				for _, known := range []string{"created", "initialized", "running", "paused", "stopped", "exited", "stopping", "removing"} {
					if state["Status"] == known {
						row["known_inspect_state"] = known
					}
				}
			}
		}
		if dials > 0 {
			r, parseErr := http.ReadRequest(bufio.NewReader(bytes.NewReader(request)))
			if parseErr != nil || r.Method != "GET" || r.URL.RequestURI() != "/v4.9.3/libpod/"+resource || r.ContentLength != 0 || dials != 1 {
				t.Fatal("actual serialized fixture request escaped closed GET")
			}
			r.Body.Close()
			row["serialized_request_verified"] = true
			resp, parseErr := http.ReadResponse(bufio.NewReader(bytes.NewReader(response)), r)
			if parseErr == nil {
				media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
				row["wire_status"] = resp.StatusCode
				row["json_content_type"] = media == "application/json"
				row["content_type_values"] = len(resp.Header.Values("Content-Type"))
				row["content_encoding_values"] = len(resp.Header.Values("Content-Encoding"))
				resp.Body.Close() // Memory-only copy; never drains the actual socket.
			}
		}
		*trace = append(*trace, row)
		return status, raw, e
	}
}
func fixtureObservationRecord(t *testing.T, o podmanObservation, trace []map[string]any) map[string]any {
	t.Helper()
	r := map[string]any{"presence": o.presence.String(), "state": o.state, "api_snapshot_only": true, "native_custody_claim": false, "cleanup_authority": false, "requests": trace}
	if o.presence == podmanPresent {
		r["inspect"] = json.RawMessage(o.inspect)
		r["inspect_bytes"] = o.inspect // Base64 preserves the exact synthetic wire JSON.
		r["inspect_sha256"] = serviceDigest(o.inspect)
	}
	if o.presence == podmanAbsent {
		v, e := podmanJSON(o.absence)
		m := podmanObject(v)
		if e != nil {
			t.Fatal("qualified fixture absence lost")
		}
		cause, _ := m["cause"].(string)
		message, _ := m["message"].(string)
		if (cause != "no such container" && cause != "no such volume") || !podmanFields(m, map[string]any{"response": json.Number("404")}) || len(m) != 3 || strings.TrimSpace(message) == "" || len(message) > 4096 {
			t.Fatal("unqualified absence cause")
		}
		// No untrusted error message/body is printed or persisted.
		r["absence_schema"] = map[string]any{"cause": cause, "response": 404, "exact_fields": len(m) == 3, "nonblank_message": strings.TrimSpace(message) != "", "message_bytes": len(message), "body_sha256": serviceDigest(o.absence)}
	}
	if o.presence == podmanUnknown && (len(o.inspect) != 0 || len(o.absence) != 0 || o.state != "") {
		t.Fatal("Unknown leaked a partial fixture snapshot")
	}
	return r
}
func fixtureObserveContainer(t *testing.T, ctx context.Context, a *podmanAPI, b v2Binding, cid, want string) map[string]any {
	t.Helper()
	p, e := podmanObservationProfile(a, b, cid)
	if e != nil {
		t.Fatal(e)
	}
	trace := []map[string]any{}
	o := boundPodmanObserver(a, b)
	o.read = fixtureObservationReader(t, a, &trace)
	got, e := o.container(ctx, p)
	if e != nil || want == "absent" && got.presence != podmanAbsent || want != "absent" && (got.presence != podmanPresent || got.state != want) {
		t.Log("synthetic API wire summaries", trace)
		t.Fatal("actual exact API container observation", want, got.presence.String(), got.state, e)
	}
	return fixtureObservationRecord(t, got, trace)
}
func fixtureObserveVolume(t *testing.T, ctx context.Context, a *podmanAPI, b v2Binding, want podmanPresence) map[string]any {
	t.Helper()
	p, e := podmanObservationProfile(a, b, "")
	if e != nil {
		t.Fatal(e)
	}
	trace := []map[string]any{}
	o := boundPodmanObserver(a, b)
	o.read = fixtureObservationReader(t, a, &trace)
	got, e := o.volume(ctx, p)
	if e != nil || got.presence != want {
		t.Fatal("actual exact API volume observation", want.String(), got.presence.String(), e)
	}
	return fixtureObservationRecord(t, got, trace)
}

// Administrator fixture control only: no public stop operation or recovery
// fallback is introduced. Caller has already retired every controller data FD.
func fixtureStopOwnedContainer(t *testing.T, ctx context.Context, w *podmanLifecycle) {
	t.Helper()
	if !regexpContainerID(w.cid) || w.owned(ctx) != nil {
		t.Fatal("fixture stop ownership")
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: w.api.dial, Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: 3 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return Err }}
	req, e := http.NewRequestWithContext(child, "POST", "http://anv.invalid/v4.9.3/libpod/containers/"+w.cid+"/stop?timeout=0", nil)
	if e != nil {
		t.Fatal(e)
	}
	response, e := client.Do(req)
	if e != nil {
		t.Fatal("fixture administrative stop unresolved")
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 1))
	if e != nil || response.StatusCode != 204 || len(body) != 0 || podmanObservationHeaders(response) != nil || w.api.current(child) != nil {
		t.Fatal("fixture administrative stop not acknowledged")
	}
}

func fixtureDisappearanceBetweenReads(t *testing.T, ctx context.Context, w *podmanLifecycle, b v2Binding) map[string]any {
	t.Helper()
	p, e := podmanObservationProfile(w.api, b, w.cid)
	if e != nil {
		t.Fatal(e)
	}
	trace := []map[string]any{}
	observer := boundPodmanObserver(w.api, b)
	read := fixtureObservationReader(t, w.api, &trace)
	removed := false
	observer.read = func(ctx context.Context, op podmanOp, target string) (int, []byte, error) {
		status, raw, e := read(ctx, op, target)
		if !removed && op == podmanObserveContainerExists && e == nil && status == 204 {
			if e := w.removeContainer(ctx); e != nil {
				t.Fatal("fixture administrative exact delete unresolved", e)
			}
			removed = true
		}
		return status, raw, e
	}
	got, e := observer.container(ctx, p)
	if !removed || e == nil || got.presence != podmanUnknown || w.containerAcknowledged || len(trace) != 2 {
		t.Fatal("actual mixed present/inspect404 became settled presence")
	}
	r := fixtureObservationRecord(t, got, trace)
	r["administrator_acknowledged_delete_between_reads"] = true
	r["observer_submitted_delete"] = false
	return r
}

func fixtureWrongLabelVolume(t *testing.T, ctx context.Context, a *podmanAPI, b v2Binding) map[string]any {
	t.Helper()
	tx := serviceDigest([]byte("ANV-OBSERVATION-WRONG-LABEL-1/" + b.Transaction))[:32]
	if tx == b.Transaction {
		t.Fatal("fixture control transaction collision")
	}
	b, e := makeV2Binding(ctx, a, b.Image, tx)
	if e != nil {
		t.Fatal(e)
	}
	p, e := podmanObservationProfile(a, b, "")
	if e != nil {
		t.Fatal(e)
	}
	status, _, e := a.operation(ctx, podmanObserveVolumeExists, p.volume, nil)
	if e != nil || status != 404 {
		t.Fatal("fixture wrong-label volume not create-only")
	}
	acknowledged, attemptedRemove, removed := false, false, false
	owned := func(raw []byte) bool {
		return validatePodmanVolume(append(append([]byte{'['}, raw...), ']'), p.volume, "org.anv.discovery", tx, p.mountpoint) == nil
	}
	cleanup := func(ctx context.Context) error {
		if !acknowledged || attemptedRemove {
			return Err
		}
		_, raw, e := a.operation(ctx, podmanObserveVolumeInspect, p.volume, nil)
		if e != nil || !owned(raw) {
			return Err
		}
		attemptedRemove = true
		if _, _, e := a.operation(ctx, podmanVolumeRemove, p.volume, nil); e != nil {
			return e
		}
		status, _, e := a.operation(ctx, podmanObserveVolumeExists, p.volume, nil)
		if e != nil || status != 404 {
			return Err
		}
		removed = true
		return nil
	}
	defer func() {
		if acknowledged && !removed {
			c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if e := cleanup(c); e != nil {
				t.Error("fixture wrong-label volume cleanup unresolved")
			}
		}
	}()
	_, raw, e := a.operation(ctx, podmanVolumeCreate, "", podmanVolumeSpec{Name: p.volume, Driver: "local", Labels: map[string]string{"org.anv.discovery": tx}, Options: map[string]string{"type": "tmpfs", "device": "tmpfs", "o": workTmpfs}})
	if e != nil || !owned(raw) {
		t.Fatal("fixture wrong-label volume allocation unresolved")
	}
	acknowledged = true
	trace := []map[string]any{}
	observer := boundPodmanObserver(a, b)
	observer.read = fixtureObservationReader(t, a, &trace)
	got, e := observer.volume(ctx, p)
	if e == nil || got.presence != podmanUnknown || len(trace) != 2 {
		t.Fatal("wrong-label derived volume adopted")
	}
	collision, e := newPodmanLifecycle(a, b.Image, tx)
	if e != nil {
		t.Fatal(e)
	}
	if collision.create(ctx) == nil || collision.volumeAttempted || collision.containerAttempted || collision.cid != "" {
		t.Fatal("preexisting wrong-label resource allocated/adopted")
	}
	if e := cleanup(ctx); e != nil {
		t.Fatal("fixture wrong-label exact removal unresolved", e)
	}
	r := fixtureObservationRecord(t, got, trace)
	r["distinct_control_transaction"] = true
	r["create_only_collision_refused"] = true
	r["administrator_exact_cleanup"] = true
	r["observer_submitted_delete"] = false
	return r
}
