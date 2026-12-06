package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// In-memory HTTP wire, no local listener, daemon, TCP or host authority. This
// exercises actual net/http request serialization and response classification.
func operationWire(t *testing.T, response string, observe func(*http.Request)) (func(context.Context, string, string) (net.Conn, error), *atomic.Int32) {
	t.Helper()
	dials := new(atomic.Int32)
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			if observe != nil {
				observe(r)
			} else {
				io.Copy(io.Discard, r.Body)
			}
			r.Body.Close()
			io.WriteString(server, response)
		}()
		return client, nil
	}, dials
}
func operationResponse(status int, body string) string {
	return fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(body), body)
}
func TestPodmanOperationRoutesAndWire(t *testing.T) {
	id, token := strings.Repeat("b", 64), strings.Repeat("a", 32)
	for _, v := range []struct {
		op                                    podmanOp
		target, method, route, body, response string
		status                                int
	}{
		{podmanImageRead, id, "GET", "images/" + id + "/json", "", "{}", 200},
		{podmanVolumeExists, "anv-work-" + token, "GET", "volumes/anv-work-" + token + "/exists", "", "", 204},
		{podmanContainerExists, "anv-" + token, "GET", "containers/anv-" + token + "/exists", "", "{\"response\":404}", 404},
		{podmanVolumeCreate, "", "POST", "volumes/create", "{\"Name\":\"synthetic\"}", "{}", 201},
		{podmanContainerCreate, "", "POST", "containers/create", "{}", "{}", 201},
		{podmanContainerStart, id, "POST", "containers/" + id + "/start", "", "", 204},
		{podmanContainerPause, id, "POST", "containers/" + id + "/pause", "", "", 204},
		{podmanContainerUnpause, id, "POST", "containers/" + id + "/unpause", "", "", 204},
		{podmanContainerRemove, id, "DELETE", "containers/" + id + "?depend=false&force=true&ignore=false&timeout=0&volumes=false", "", "[]", 200},
		{podmanVolumeRemove, "anv-work-" + token, "DELETE", "volumes/anv-work-" + token + "?force=false", "", "", 204},
		{podmanExecCreate, id, "POST", "containers/" + id + "/exec", "{}", "{}", 201},
		{podmanExecInspect, id, "GET", "exec/" + id + "/json", "", "{}", 200},
	} {
		t.Run(v.route, func(t *testing.T) {
			dial, count := operationWire(t, operationResponse(v.status, v.response), func(r *http.Request) {
				b, e := io.ReadAll(r.Body)
				if e != nil || string(b) != v.body || r.Method != v.method || r.URL.RequestURI() != "/v4.9.3/libpod/"+v.route || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Idempotency-Key") != "" {
					t.Error("request escaped exact operation")
				}
			})
			status, _, e := podmanExchange(context.Background(), v.op, v.target, []byte(v.body), dial, func(context.Context) error { return nil })
			if e != nil || status != v.status || count.Load() != 1 {
				t.Fatal("wire control", status, e, count.Load())
			}
		})
	}
}
func TestPodmanOperationBoundsStatusesAndIdentity(t *testing.T) {
	id := strings.Repeat("b", 64)
	for _, v := range []struct {
		name, response string
		post           bool
	}{
		{"redirect", operationResponse(307, "{}"), false},
		{"already-running", operationResponse(304, ""), false},
		{"foreign-success", operationResponse(202, "{}"), false},
		{"server-error", operationResponse(500, "{}"), false},
		{"duplicate-json", operationResponse(201, "{\"Id\":1,\"Id\":2}"), false},
		{"trailing-json", operationResponse(201, "{}{}"), false},
		{"oversize", operationResponse(201, strings.Repeat(" ", 65537)), false},
		{"truncated", "HTTP/1.1 201 Created\r\nContent-Length: 20\r\n\r\n{}", false},
		{"oversize-header", "HTTP/1.1 201 Created\r\nX-Big: " + strings.Repeat("x", 20000) + "\r\nContent-Length: 2\r\n\r\n{}", false},
		{"postidentity", operationResponse(201, "{\"Id\":\""+id+"\"}"), true},
	} {
		t.Run(v.name, func(t *testing.T) {
			dial, count := operationWire(t, v.response, nil)
			var checks atomic.Int32
			_, receipt, e := podmanExchange(context.Background(), podmanContainerCreate, "", []byte("{}"), dial, func(context.Context) error {
				if checks.Add(1) > 1 && v.post {
					return Err
				}
				return nil
			})
			if v.post && podmanCandidateCID(receipt) != id {
				t.Fatal("bounded candidate receipt lost after postidentity failure")
			}
			if !errors.Is(e, errPodmanMutationUnknown) || count.Load() != 1 {
				t.Fatal("mutation failure was treated as settled or replayed", e, count.Load())
			}
		})
	}
	for _, target := range []string{"", id[:12], "../foreign", id + "?all=true", id + "/start", strings.ToUpper(id), "unix:///tmp/daemon"} {
		dial, count := operationWire(t, operationResponse(204, ""), nil)
		if _, _, e := podmanExchange(context.Background(), podmanContainerStart, target, nil, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("invalid route dialed", target)
		}
	}
	for _, body := range []string{"[]", "null", "{}{}", "{\"a\":1,\"a\":2}", strings.Repeat(" ", 16385)} {
		dial, count := operationWire(t, operationResponse(201, "{}"), nil)
		if _, _, e := podmanExchange(context.Background(), podmanContainerCreate, "", []byte(body), dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("invalid body dialed")
		}
	}
	for _, response := range []string{operationResponse(404, ""), operationResponse(404, "{}"), operationResponse(404, "{\"response\":500}"), operationResponse(500, "{\"response\":404}")} {
		dial, _ := operationWire(t, response, nil)
		if _, _, e := podmanExchange(context.Background(), podmanContainerExists, id, nil, dial, func(context.Context) error { return nil }); e == nil {
			t.Fatal("ambiguous absence accepted")
		}
	}
	dial, count := operationWire(t, operationResponse(204, ""), nil)
	if _, _, e := podmanExchange(context.Background(), podmanContainerStart, id, nil, dial, func(context.Context) error { return Err }); e == nil || count.Load() != 0 {
		t.Fatal("failed preidentity dialed")
	}
}
func TestPodmanDelayedCreateRemainsUnresolved(t *testing.T) {
	accepted, release, committed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			close(accepted)
			<-release
			close(committed)
		}()
		return client, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, e := podmanExchange(ctx, podmanContainerCreate, "", []byte("{}"), dial, func(context.Context) error { return nil })
		result <- e
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("server did not accept")
	}
	cancel()
	select {
	case e := <-result:
		if !errors.Is(e, errPodmanMutationUnknown) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("request did not cancel")
	}
	select {
	case <-committed:
		t.Fatal("control committed before release")
	default:
	}
	// The original request can commit later. An unknown receipt is a barrier,
	// even if another independent observation would currently report absence.
	w := &podmanLifecycle{volumeAttempted: true, volumeAcknowledged: true, containerAttempted: true, candidateCID: strings.Repeat("b", 64)}
	if !errors.Is(w.remove(context.Background()), errPodmanMutationUnknown) {
		t.Fatal("unknown create permitted cleanup")
	}
	close(release)
	select {
	case <-committed:
	case <-time.After(time.Second):
		t.Fatal("late commit control failed")
	}
	if !errors.Is(w.remove(context.Background()), errPodmanMutationUnknown) {
		t.Fatal("late commit was retrospectively settled")
	}
}
func TestPodmanImageAndWorkspaceProfileVariants(t *testing.T) {
	capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-amd64-discovery.json"))
	// The historical compact discovery report omits its image. Use the full
	// committed synthetic managed-service artifact for the image schema control.
	raw, e := os.ReadFile(filepath.Join("..", "..", "harness", "evidence", "055-kernel-service-amd64-actual.json"))
	if e != nil {
		t.Fatal(e)
	}
	var report struct{ Managed map[string]json.RawMessage }
	if json.Unmarshal(raw, &report) != nil {
		t.Fatal("image capture envelope")
	}
	capture["image"] = report.Managed["image"]
	var i map[string]any
	json.Unmarshal(capture["image"], &i)
	id, _ := i["Id"].(string)
	if validatePodmanImage(capture["image"], id, "amd64") != nil {
		t.Fatal("actual image control")
	}
	for _, fault := range []string{"id", "arch", "env", "volumes", "volumes-type", "onbuild", "healthcheck"} {
		var c map[string]any
		json.Unmarshal(capture["image"], &c)
		switch fault {
		case "id":
			c["Id"] = strings.Repeat("e", 64)
		case "arch":
			c["Architecture"] = "arm64"
		case "env":
			c["Config"].(map[string]any)["Env"] = []string{"PROJECT=synthetic"}
		case "volumes":
			c["Config"].(map[string]any)["Volumes"] = map[string]any{"/host": map[string]any{}}
		case "volumes-type":
			c["Config"].(map[string]any)["Volumes"] = []any{}
		case "healthcheck":
			c["Config"].(map[string]any)["Healthcheck"] = map[string]any{"Test": []string{"CMD", "/synthetic"}}
		case "onbuild":
			c["Config"].(map[string]any)["OnBuild"] = []string{"RUN /synthetic"}
		}
		b, _ := json.Marshal(c)
		if validatePodmanImage(b, id, "amd64") == nil {
			t.Fatal("image policy fault", fault)
		}
	}
	p, b := podmanExpected(t, capture, "writer_inspect")
	p.workspace = true
	if validatePodmanInspection(b, p) == nil {
		t.Fatal("discovery profile accepted as workspace")
	}
	var c []map[string]any
	json.Unmarshal(b, &c)
	c[0]["Path"] = "/bin/sleep"
	c[0]["Args"] = []string{"3600"}
	config := c[0]["Config"].(map[string]any)
	config["WorkingDir"] = "/work"
	config["Env"] = []string{workHome, workTemp, "HOSTNAME=anv", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	b, _ = json.Marshal(c)
	if validatePodmanInspection(b, p) != nil {
		t.Fatal("exact workspace variant refused")
	}
	p.workspace = false
	if validatePodmanInspection(b, p) == nil {
		t.Fatal("workspace variant accepted as discovery")
	}
}
