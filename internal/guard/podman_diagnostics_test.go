package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestPodmanClosedFailurePreservesOriginalIdentity(t *testing.T) {
	private := errors.New("private endpoint payload and path")
	for _, cause := range []error{Err, errPodmanMutationUnknown, context.Canceled, context.DeadlineExceeded, private, fmt.Errorf("private wrapper: %w", errPodmanMutationUnknown)} {
		got := podmanClosedFailure(cause, "finite exec fixed stage")
		if !errors.Is(got, cause) || strings.Contains(got.Error(), "private") {
			t.Fatal("identity/redaction", got)
		}
		for _, sentinel := range []error{Err, errPodmanMutationUnknown, context.Canceled, context.DeadlineExceeded, private} {
			if errors.Is(got, sentinel) != errors.Is(cause, sentinel) {
				t.Fatal("diagnostic changed original error membership", got)
			}
		}
		// The journaled caller previously returned only Err. Copying a closed
		// lower label must not import unknown/context/private memberships there.
		outer := podmanStageFailure(Err, "provider finite execution", got)
		if !errors.Is(outer, Err) || !strings.Contains(outer.Error(), "finite exec fixed stage") || strings.Contains(outer.Error(), "private") {
			t.Fatal("outer label", outer)
		}
		for _, sentinel := range []error{errPodmanMutationUnknown, context.Canceled, context.DeadlineExceeded, private} {
			if errors.Is(outer, sentinel) {
				t.Fatal("outer caller acquired lower authority class", outer)
			}
		}
	}
}

func TestPodmanFinitePreflightStageHasNoActions(t *testing.T) {
	for _, tc := range []struct {
		w     podmanLifecycle
		argv  []string
		stage string
	}{
		{podmanLifecycle{journaled: true}, []string{"/bin/true"}, "finite exec gate configuration"},
		{podmanLifecycle{}, nil, "finite exec input/ownership admission"},
		{podmanLifecycle{execBlocked: true}, []string{"/bin/true"}, "finite exec input/ownership admission"},
	} {
		r, e := tc.w.execFiniteGated(context.Background(), tc.argv, nil, nil, nil)
		if !errors.Is(e, Err) || !reflect.DeepEqual(r, podmanExecResult{}) || e.Error() != Err.Error()+": "+tc.stage {
			t.Fatal("preflight changed result/class", r, e)
		}
	}
}

func TestPodmanGETClosedRefusalsAndWire(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		gateErr error
		stage   string
	}{
		{"success", 200, "{}", nil, ""},
		{"status", 403, "private response", nil, "service GET status policy"},
		{"bound", 200, strings.Repeat("x", 65537), nil, "service GET body bound"},
		{"json", 200, "private invalid JSON", nil, "service GET JSON policy"},
		{"identity", 200, "{}", errors.New("private identity"), "service GET identity postgate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateCalls := 0
			dial, count := operationWire(t, operationResponse(tc.status, tc.body), func(r *http.Request) {
				if r.Method != "GET" || r.URL.RequestURI() != "/v4.9.3/libpod/version" {
					t.Error("GET request changed")
				}
			})
			data, e := podmanGET(context.Background(), "version", dial, func(context.Context) error { gateCalls++; return tc.gateErr })
			if count.Load() != 1 {
				t.Fatal("GET retried", count.Load())
			}
			if tc.stage == "" {
				if e != nil || string(data) != "{}" || gateCalls != 1 {
					t.Fatal("positive", e)
				}
				return
			}
			if !errors.Is(e, Err) || len(data) != 0 || e.Error() != Err.Error()+": "+tc.stage || strings.Contains(e.Error(), "private") {
				t.Fatal("refusal output/class", e)
			}
			want := 1
			if tc.name == "status" || tc.name == "bound" {
				want = 0
			}
			if gateCalls != want {
				t.Fatal("postgate call order changed", gateCalls, want)
			}
		})
	}
	for _, tc := range []struct {
		cause error
		label string
	}{
		{&net.OpError{Op: "dial", Err: errors.New("private endpoint")}, "HTTP exchange transport dial"},
		{&net.DNSError{Err: "private endpoint", IsTimeout: true}, "HTTP exchange transport timeout"},
	} {
		calls := 0
		_, e := podmanGET(context.Background(), "info", func(context.Context, string, string) (net.Conn, error) { calls++; return nil, tc.cause }, func(context.Context) error { t.Fatal("failed GET reached postgate"); return nil })
		if calls != 1 || !errors.Is(e, Err) || !strings.Contains(e.Error(), tc.label) || strings.Contains(e.Error(), "private") || errors.Is(e, tc.cause) {
			t.Fatal("GET transport classification", calls, e)
		}
	}
}
