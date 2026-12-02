package guard

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestJournaledPodmanImmutableModeAndNoLegacyCleanup(t *testing.T) {
	// No API is supplied. Any legacy fallback reaching a provider would panic;
	// all mode refusals must happen before touching even an acknowledged CID.
	w := &podmanLifecycle{journaled: true, cid: strings.Repeat("c", 64), volumeAttempted: true, volumeAcknowledged: true, containerAttempted: true, containerAcknowledged: true}
	ctx := context.Background()
	for _, action := range []func() error{
		func() error { return w.create(ctx) },
		func() error { return w.prepareCreate(ctx) },
		func() error { return w.transition(ctx, podmanContainerUnpause) },
		func() error { return w.remove(ctx) },
		func() error { return w.removeContainer(ctx) },
	} {
		if action() == nil {
			t.Fatal("provider mode inherited legacy fallback")
		}
	}
	if _, e := w.execFinite(ctx, []string{"/bin/true"}, nil); e == nil {
		t.Fatal("legacy execution bypassed gates")
	}
	if _, e := w.frozenFile(ctx, "selected.txt", nil); e == nil {
		t.Fatal("legacy export bypassed gates")
	}
	if _, e := w.execFiniteGated(ctx, []string{"/bin/true"}, nil, nil, nil); e == nil {
		t.Fatal("provider execution lacks original custody/gates")
	}
	if _, e := w.frozenFileHeld(ctx, "selected.txt", nil, nil); e == nil {
		t.Fatal("provider export reacquired custody")
	}
	called := false
	w = &podmanLifecycle{requestDial: func(context.Context, string, string) (net.Conn, error) { called = true; return nil, Err }}
	if _, e := w.dial(ctx, "unix", ""); e == nil || called {
		t.Fatal("legacy mode accepted provider instrumentation/dialer")
	}
}

func TestJournaledPodmanStrictPreallocationEnvelope(t *testing.T) {
	target := "anv-" + strings.Repeat("a", 32)
	for _, value := range []struct {
		op            podmanOp
		target, cause string
	}{
		{podmanPreallocateContainerAbsent, target, "no such container"},
		{podmanObserveVolumeExists, "anv-work-" + strings.Repeat("a", 32), "no such volume"},
	} {
		absent := observationAbsent(value.op == podmanObserveVolumeExists)
		method, resource, _, mutation := podmanEndpoint(value.op, value.target)
		if method != "GET" || mutation {
			t.Fatal("preallocation route is not read-only")
		}
		dial, count := operationWire(t, operationResponse(404, string(absent)), func(r *http.Request) {
			if r.Method != "GET" || r.URL.RequestURI() != "/v4.9.3/libpod/"+resource {
				t.Error("actual preallocation serialization")
			}
		})
		status, raw, e := podmanExchange(context.Background(), value.op, value.target, nil, dial, func(context.Context) error { return nil })
		if e != nil || status != 404 || !bytes.Equal(raw, absent) || count.Load() != 1 {
			t.Fatal("qualified preallocation absence", e)
		}
		for _, response := range []string{
			operationResponse(404, `{"response":404}`),
			operationResponse(404, `{"cause":"no such image","message":"missing","response":404}`),
			operationResponse(404, `{"cause":"`+value.cause+`","message":"missing","response":404,"extra":0}`),
			strings.Replace(operationResponse(404, string(absent)), "Content-Type: application/json\r\n", "", 1),
			strings.Replace(operationResponse(404, string(absent)), "Content-Type: application/json", "Content-Type: text/plain", 1),
		} {
			dial, count := operationWire(t, response, nil)
			if _, _, e := podmanExchange(context.Background(), value.op, value.target, nil, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 1 {
				t.Fatal("unqualified404 became absence")
			}
		}
	}
	for _, target := range []string{"", strings.Repeat("c", 64), "anv-short", "anv-" + strings.Repeat("A", 32), "anv-" + strings.Repeat("a", 32) + "?external=true"} {
		dial, count := operationWire(t, operationResponse(404, string(observationAbsent(false))), nil)
		if _, _, e := podmanExchange(context.Background(), podmanPreallocateContainerAbsent, target, nil, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("invalid preallocation name dialed")
		}
	}
	if podmanObservationOperation(podmanPreallocateContainerAbsent) {
		t.Fatal("preallocation check broadened exact-CID observers")
	}
}

func TestJournaledPodmanClosedFailedAndCancellationRefusals(t *testing.T) {
	ctx := context.Background()
	var absent *journaledPodman
	if absent.create(ctx) == nil || absent.transition(ctx, podmanContainerStart) == nil {
		t.Fatal("nil provider action")
	}
	if _, e := absent.execFinite(ctx, []string{"/bin/true"}, nil); e == nil {
		t.Fatal("nil exec")
	}
	if _, e := absent.frozenFile(ctx, "selected.txt"); e == nil {
		t.Fatal("nil export")
	}
	absent.close()
	for _, mode := range []string{"closed", "failed", "canceled", "missing-api", "recovered"} {
		t.Run(mode, func(t *testing.T) {
			_, j := newV2Fixture(t)
			lifetime, cancel := context.WithCancel(ctx)
			defer cancel()
			g := &journaledPodman{lifetime: lifetime, cancel: cancel, w: &podmanLifecycle{journaled: true}, j: j, binding: j.intent.Binding}
			switch mode {
			case "closed":
				g.close()
			case "failed":
				g.fail()
			case "canceled":
				cancel()
			case "recovered":
				j.recovered = true
			}
			if g.create(ctx) == nil || !g.failed || !j.closed || g.transition(ctx, podmanContainerStart) == nil {
				t.Fatal("inert provider touched missing API")
			}
			if result, e := g.execFinite(ctx, []string{"/bin/true"}, nil); e == nil || result.terminal || result.out != nil || result.stderr != nil {
				t.Fatal("inert provider exposed execution result")
			}
			if b, e := g.frozenFile(ctx, "selected.txt"); e == nil || b != nil {
				t.Fatal("inert provider exposed export")
			}
			if len(j.records) != 1 {
				t.Fatal("inert provider appended action metadata")
			}
			g.close()
		})
	}
	// Cancellation must reach the active request context before close waits for
	// its serialized owner. This test uses no provider/IO or arbitrary sleep.
	_, j := newV2Fixture(t)
	lifetime, cancel := context.WithCancel(ctx)
	g := &journaledPodman{lifetime: lifetime, cancel: cancel, j: j}
	g.mu.Lock()
	closed := make(chan struct{})
	go func() { g.close(); close(closed) }()
	select {
	case <-lifetime.Done():
	case <-time.After(time.Second):
		g.mu.Unlock()
		t.Fatal("close waited for owner before canceling request")
	}
	g.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close did not join serialized owner")
	}
	if !j.closed || !g.closed {
		t.Fatal("local handles retained")
	}
}
