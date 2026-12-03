package guard

// In-memory wire controls only; no installed provider or guest resize claim.
import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestPodmanHTTPTransportClosedDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{io.EOF, "EOF"},
		{io.ErrUnexpectedEOF, "unexpected EOF"},
		{Err, "guard refusal"},
		{&net.OpError{Op: "dial", Err: errors.New("private provider text")}, "dial"},
		{&net.OpError{Op: "read", Err: errors.New("private provider text")}, "read"},
		{&net.OpError{Op: "write", Err: errors.New("private provider text")}, "write"},
		{&net.OpError{Op: "private provider text", Err: errors.New("private provider text")}, ""},
		{errors.New("private provider text"), ""},
	} {
		err := &url.Error{Op: "Post", URL: "http://private.invalid", Err: tc.err}
		want := strings.TrimSpace("HTTP exchange transport " + tc.want)
		if got := podmanHTTPTransportStage(context.Background(), err); got != want {
			t.Fatalf("closed diagnostic: got %q want %q", got, want)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if podmanHTTPTransportStage(ctx, err) != "HTTP exchange context expired" {
			t.Fatal("context cancellation diagnostic lost precedence")
		}
		for _, base := range []error{Err, errPodmanMutationUnknown} {
			failure := podmanOperationFailure(base, podmanHTTPTransportStage(context.Background(), err))
			if !errors.Is(failure, base) || strings.Contains(failure.Error(), "private") {
				t.Fatal("diagnostic changed refusal class or exposed provider text")
			}
		}
	}
}

func TestPodmanClosedStagePreservesCallerClassAndHidesRawCause(t *testing.T) {
	private := errors.New("private provider endpoint and payload")
	for _, base := range []error{Err, errPodmanMutationUnknown} {
		lower := podmanOperationFailure(errPodmanMutationUnknown, "HTTP exchange transport timeout")
		for _, tc := range []struct {
			cause  error
			detail string
		}{{nil, ""}, {private, ""}, {context.Canceled, ""}, {context.DeadlineExceeded, ""},
			{lower, ": HTTP exchange transport timeout"}, {errors.Join(private, lower), ": HTTP exchange transport timeout"}} {
			got := podmanStageFailure(base, "owner boundary", tc.cause)
			want := base.Error() + ": owner boundary" + tc.detail
			if got.Error() != want || strings.Contains(got.Error(), "private") || errors.Is(got, private) {
				t.Fatal("closed diagnostics exposed raw cause", got)
			}
			for _, sentinel := range []error{Err, errPodmanMutationUnknown, context.Canceled, context.DeadlineExceeded} {
				if errors.Is(got, sentinel) != errors.Is(base, sentinel) {
					t.Fatal("diagnostics changed caller failure classification", got)
				}
			}
		}
	}
}

func TestPodmanResizeClosedWireAndRefusals(t *testing.T) {
	id := strings.Repeat("c", 64)
	dial, count := operationWire(t, operationResponse(201, ""), func(r *http.Request) {
		body, e := io.ReadAll(r.Body)
		if e != nil || len(body) != 0 || r.Method != "POST" || r.URL.RequestURI() != "/v4.9.3/libpod/exec/"+id+"/resize?h=24&w=80" || r.Header.Get("Content-Type") != "" {
			t.Error("resize escaped exact query/empty body")
		}
	})
	status, body, e := podmanOperation(context.Background(), podmanExecResize, id, map[string]uint16{"h": 24, "w": 80}, dial, func(context.Context) error { return nil })
	if e != nil || status != 201 || len(body) != 0 || count.Load() != 1 {
		t.Fatal("fixed201 empty resize receipt", status, e, count.Load())
	}
	for _, input := range []string{``, `{}`, `{"h":24}`, `{"h":24,"w":80,"extra":1}`, `{"h":24,"w":80,"h":25}`, `{"h":0,"w":80}`, `{"h":24,"w":65536}`, `{"h":-1,"w":80}`, `{"h":24.0,"w":80}`, `{"h":"24","w":80}`, `{"h":2.4e1,"w":80}`} {
		dial, count := operationWire(t, operationResponse(201, ""), nil)
		if _, _, e := podmanExchange(context.Background(), podmanExecResize, id, []byte(input), dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("invalid control opened a request", input, e, count.Load())
		}
	}
	for _, response := range []string{operationResponse(201, `{}`), operationResponse(204, ""), operationResponse(307, ""), operationResponse(500, `{}`)} {
		dial, count := operationWire(t, response, nil)
		if _, _, e := podmanExchange(context.Background(), podmanExecResize, id, []byte(`{"h":24,"w":80}`), dial, func(context.Context) error { return nil }); !errors.Is(e, errPodmanMutationUnknown) || count.Load() != 1 {
			t.Fatal("bad resize receipt retried or settled", e, count.Load())
		}
	}
	for _, target := range []string{"", id[:12], id + "?running=true", "../foreign"} {
		dial, count := operationWire(t, operationResponse(201, ""), nil)
		if _, _, e := podmanExchange(context.Background(), podmanExecResize, target, []byte(`{"h":24,"w":80}`), dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("invalid resize target dialed", target, e)
		}
	}
}
