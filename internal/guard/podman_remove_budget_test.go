package guard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Real net/http over an owned in-memory wire. No daemon or host authority.
// Request waits use the production operation context. The synthetic server is
// stopped only AFTER that operation returns, then joins before this test passes.
func TestPodmanRemoveExchangeBudget(t *testing.T) {
	for _, test := range []struct {
		name, response string
		op             podmanOp
		delay          time.Duration
		parentLimit    time.Duration
		cancelOnRead   bool
		stallBody      bool
		closeOnRead    bool
		postRefuse     bool
		wantSuccess    bool
		wantStage      string
	}{
		{name: "valid-teardown-header-after-three-seconds", op: podmanContainerRemove, delay: 3200 * time.Millisecond, response: operationResponse(200, fmt.Sprintf(`[{"Id":%q,"Err":null}]`, strings.Repeat("b", 64))), wantSuccess: true},
		{name: "other-mutation-keeps-header-bound", op: podmanContainerPause, delay: 3200 * time.Millisecond, response: operationResponse(204, ""), wantStage: "HTTP exchange transport timeout"},
		{name: "delete-retains-whole-request-deadline", op: podmanContainerRemove, wantStage: "HTTP exchange context expired"},
		{name: "delete-stalled-body", op: podmanContainerRemove, response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[", stallBody: true, wantStage: "HTTP response body read"},
		{name: "delete-truncated-body", op: podmanContainerRemove, response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[", wantStage: "HTTP response body read"},
		{name: "delete-shorter-parent", op: podmanContainerRemove, parentLimit: 250 * time.Millisecond, wantStage: "HTTP exchange context expired"},
		{name: "delete-cancel-after-dispatch", op: podmanContainerRemove, cancelOnRead: true, wantStage: "HTTP exchange context expired"},
		{name: "delete-lost-ack-no-retry", op: podmanContainerRemove, closeOnRead: true},
		{name: "late-delete-invalid-status", op: podmanContainerRemove, delay: 3200 * time.Millisecond, response: operationResponse(500, "[]"), wantStage: "HTTP response status"},
		{name: "late-delete-postidentity-refusal", op: podmanContainerRemove, delay: 3200 * time.Millisecond, response: operationResponse(200, "[]"), postRefuse: true, wantStage: "HTTP response postidentity"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			parent, stopParent := context.WithCancel(context.Background())
			defer stopParent()
			if test.parentLimit != 0 {
				var cancel context.CancelFunc
				parent, cancel = context.WithTimeout(parent, test.parentLimit)
				defer cancel()
			}
			var dials, requests, gates atomic.Int32
			var sentMethod, sentURI string
			var postDeadline time.Time
			stopWire := make(chan struct{})
			joined := make(chan struct{})
			dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
				if dials.Add(1) != 1 {
					return nil, Err // no retry can become a second successful request
				}
				client, server := net.Pipe()
				go func() {
					defer close(joined)
					defer server.Close()
					req, e := http.ReadRequest(bufio.NewReader(server))
					if e != nil {
						return
					}
					requests.Add(1)
					sentMethod, sentURI = req.Method, req.URL.RequestURI()
					io.Copy(io.Discard, req.Body)
					req.Body.Close()
					if test.cancelOnRead {
						stopParent()
					}
					if test.closeOnRead {
						return
					}
					if test.response == "" {
						<-stopWire // operation must return on its own request deadline first
						return
					}
					timer := time.NewTimer(test.delay)
					defer timer.Stop()
					select {
					case <-stopWire:
						return
					case <-timer.C:
					}
					io.WriteString(server, test.response)
					if test.stallBody {
						<-stopWire
					}
				}()
				return client, nil
			}
			current := func(ctx context.Context) error {
				if gates.Add(1) == 2 {
					postDeadline, _ = ctx.Deadline()
				}
				if gates.Load() == 2 && test.postRefuse {
					return Err
				}
				return nil
			}
			started := time.Now()
			status, raw, e := podmanExchange(parent, test.op, strings.Repeat("b", 64), nil, dial, current)
			elapsed := time.Since(started)
			close(stopWire)
			if dials.Load() != 1 {
				t.Fatal("missing request or mutation retry")
			}
			select {
			case <-joined:
			case <-time.After(2 * time.Second):
				t.Fatal("synthetic wire server did not join")
			}
			method, route, _, _ := podmanEndpoint(test.op, strings.Repeat("b", 64))
			if requests.Load() != 1 || sentMethod != method || sentURI != "/v4.9.3/libpod/"+route {
				t.Fatal("exact dispatched operation was not observed")
			}
			if test.name == "delete-retains-whole-request-deadline" || test.stallBody {
				if elapsed < 9*time.Second || elapsed > 15*time.Second {
					t.Fatal("whole request deadline lost, shortened or expanded", elapsed)
				}
			}
			if test.parentLimit != 0 && elapsed > test.parentLimit+2*time.Second {
				t.Fatal("shorter parent deadline was replaced", elapsed)
			}

			if test.wantSuccess {
				if e != nil || status != 200 || string(raw) != fmt.Sprintf(`[{"Id":%q,"Err":null}]`, strings.Repeat("b", 64)) || gates.Load() != 2 || time.Since(started) < 3*time.Second {
					t.Fatalf("bounded late valid DELETE refused: %v", e)
				}
				if postDeadline.IsZero() || postDeadline.Before(started.Add(9*time.Second)) || postDeadline.After(started.Add(11*time.Second)) {
					t.Fatal("postidentity did not share the original ten-second request deadline")
				}
				return
			}
			if !errors.Is(e, errPodmanMutationUnknown) {
				t.Fatal("failed or unacknowledged mutation gained a receipt")
			}
			if test.wantStage != "" {
				var stage *podmanFailureStage
				if !errors.As(e, &stage) || stage.stage != test.wantStage {
					t.Fatalf("wrong closed failure stage: %v", e)
				}
			}
			wantGates := int32(1)
			if test.wantStage == "HTTP response status" || test.postRefuse {
				wantGates = 2
			}
			if gates.Load() != wantGates {
				t.Fatal("identity gate count changed")
			}
			if status == 0 && len(raw) != 0 {
				t.Fatal("missing response exposed receipt bytes")
			}
		})
	}
}
