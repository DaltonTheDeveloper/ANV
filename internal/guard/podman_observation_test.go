package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Synthetic parser model derived from a historical created capture. Changing
// its state below is NOT evidence of native running/paused/exited behavior.
func observationFixture(t *testing.T) (podmanProfile, []byte, []byte) {
	t.Helper()
	capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-amd64-discovery.json"))
	p, raw := podmanExpected(t, capture, "writer_inspect")
	c := podmanOne(raw)
	p.label, p.workspace = "org.anv.run", true
	p.volume = "anv-work-" + p.transaction
	p.mountpoint = "/approved/graph/volumes/" + p.volume + "/_data"
	c["Name"], c["Path"], c["Args"] = "anv-"+p.transaction, "/bin/sleep", []string{"3600"}
	config := podmanObject(c["Config"])
	config["Labels"] = map[string]string{p.label: p.transaction}
	config["WorkingDir"] = "/work"
	config["Env"] = []string{workHome, workTemp, "HOSTNAME=anv", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	mount := podmanObject(c["Mounts"].([]any)[0])
	mount["Name"], mount["Source"] = p.volume, p.mountpoint
	podmanObject(c["HostConfig"])["Binds"] = []string{p.volume + ":/work:rw,nocopy,rprivate,nosuid,nodev,rbind"}
	body, _ := json.Marshal(c)
	if _, e := podmanObservedContainerState(body, p); e != nil {
		t.Fatal("synthetic created model", e)
	}
	v := podmanOne(capture["volume_inspect"])
	v["Name"], v["Mountpoint"], v["Labels"] = p.volume, p.mountpoint, map[string]string{p.label: p.transaction}
	volume, _ := json.Marshal(v)
	return p, body, volume
}
func observationAbsent(volume bool) []byte {
	cause := "no such container"
	if volume {
		cause = "no such volume"
	}
	b, _ := json.Marshal(map[string]any{"cause": cause, "message": "synthetic missing object (no ID echo)", "response": 404})
	return b
}

func TestPodmanObservationClosedWireAndErrorSchema(t *testing.T) {
	id, tx := strings.Repeat("c", 64), strings.Repeat("a", 32)
	for _, c := range []struct {
		op             podmanOp
		target, route  string
		exists, volume bool
	}{
		{podmanObserveContainerExists, id, "containers/" + id + "/exists?external=false", true, false},
		{podmanObserveContainerInspect, id, "containers/" + id + "/json", false, false},
		{podmanObserveVolumeExists, "anv-work-" + tx, "volumes/anv-work-" + tx + "/exists", true, true},
		{podmanObserveVolumeInspect, "anv-work-" + tx, "volumes/anv-work-" + tx + "/json", false, true},
	} {
		status, body := 200, "{}"
		if c.exists {
			status, body = 204, ""
		}
		response := operationResponse(status, body)
		if status == 204 {
			response = strings.Replace(response, "Content-Type: application/json\r\n", "", 1)
		}
		dial, count := operationWire(t, response, func(r *http.Request) {
			if r.Method != "GET" || r.URL.RequestURI() != "/v4.9.3/libpod/"+c.route || r.ContentLength != 0 || r.Header.Get("Accept-Encoding") != "" {
				t.Error("observer escaped exact GET route")
			}
		})
		got, _, e := podmanExchange(context.Background(), c.op, c.target, nil, dial, func(context.Context) error { return nil })
		if e != nil || got != status || count.Load() != 1 {
			t.Fatal("positive observation wire", c.op, got, e)
		}
		for _, target := range []string{"", id[:12], "../foreign", id + "?external=true", id + "/json", "anv-" + tx, "anv-discovery-" + tx} {
			dial, count := operationWire(t, response, nil)
			if _, _, e := podmanExchange(context.Background(), c.op, target, nil, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
				t.Fatal("invalid observation target dialed", c.op, target)
			}
		}
		if c.exists {
			absent := observationAbsent(c.volume)
			dial, _ := operationWire(t, operationResponse(404, string(absent)), nil)
			status, raw, e := podmanExchange(context.Background(), c.op, c.target, nil, dial, func(context.Context) error { return nil })
			if e != nil || status != 404 || !bytes.Equal(raw, absent) {
				t.Fatal("typed native absent envelope", e)
			}
		}
	}
	for _, body := range []string{`{}`, `{"response":404}`, `{"cause":"no such image","message":"missing","response":404}`, `{"cause":"no such container","message":"","response":404}`, `{"cause":"no such container","message":null,"response":404}`, `{"cause":"no such container","message":"missing","response":"404"}`, `{"cause":"no such container","message":"missing","response":404.0}`, `{"cause":"no such container","message":"missing","response":404,"response":404}`, `{"cause":"no such container","message":"missing","response":404,"extra":0}`, string(observationAbsent(false)) + `{}`} {
		dial, _ := operationWire(t, operationResponse(404, body), nil)
		if _, _, e := podmanExchange(context.Background(), podmanObserveContainerExists, id, nil, dial, func(context.Context) error { return nil }); e == nil {
			t.Fatal("ambiguous new absence accepted")
		}
	}
	valid := operationResponse(404, string(observationAbsent(false)))
	for _, response := range []string{
		strings.Replace(valid, "application/json", "text/html", 1),
		strings.Replace(valid, "Content-Type: application/json\r\n", "", 1),
		strings.Replace(valid, "Content-Type: application/json\r\n", "Content-Type: application/json\r\nContent-Type: application/json\r\n", 1),
		strings.Replace(valid, "Content-Type:", "Content-Encoding: identity\r\nContent-Type:", 1),
		strings.Replace(valid, "Content-Type:", "Content-Encoding: \r\nContent-Encoding: gzip\r\nContent-Type:", 1),
		strings.Replace(valid, "application/json", "application/json; unknown=x", 1),
		operationResponse(200, string(observationAbsent(false))),
		operationResponse(204, "undeclared-by-HTTP204-body"),
	} {
		dial, _ := operationWire(t, response, nil)
		if _, _, e := podmanExchange(context.Background(), podmanObserveContainerExists, id, nil, dial, func(context.Context) error { return nil }); e == nil {
			t.Fatal("unsupported observation wire accepted")
		}
	}
}

func TestPodmanObservationRequestIdentityAndCancellation(t *testing.T) {
	p, body, _ := observationFixture(t)
	for request := 1; request <= 3; request++ {
		for _, failAt := range []int{1, 2} {
			calls := 0
			o := podmanObserver{current: func(context.Context) error { return nil }, read: func(ctx context.Context, op podmanOp, target string) (int, []byte, error) {
				calls++
				status, raw := 204, ""
				if op == podmanObserveContainerInspect {
					status, raw = 200, string(body)
				}
				dial, dials := operationWire(t, operationResponse(status, raw), nil)
				checks := 0
				got, result, e := podmanExchange(ctx, op, target, nil, dial, func(context.Context) error {
					checks++
					if calls == request && checks == failAt {
						return Err
					}
					return nil
				})
				if calls == request && dials.Load() != int32(failAt-1) {
					t.Error("identity failure dial/retry count")
				}
				return got, result, e
			}}
			got, e := o.container(context.Background(), p)
			if e == nil || got.presence != podmanUnknown || len(got.inspect) != 0 || len(got.absence) != 0 || calls != request {
				t.Fatal("per-request identity failure promoted a snapshot")
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := podmanObserver{current: func(context.Context) error { t.Error("canceled observation checked binding"); return nil }, read: func(context.Context, podmanOp, string) (int, []byte, error) {
		t.Error("canceled observation read")
		return 204, nil, nil
	}}
	if got, e := o.container(ctx, p); e == nil || got.presence != podmanUnknown {
		t.Fatal("pre-canceled observation became present")
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	checks, reads := 0, 0
	o = podmanObserver{current: func(context.Context) error {
		checks++
		if checks == 2 {
			cancel()
		}
		return nil
	}, read: func(context.Context, podmanOp, string) (int, []byte, error) {
		reads++
		if reads == 2 {
			return 200, body, nil
		}
		return 204, nil, nil
	}}
	if got, e := o.container(ctx, p); e == nil || got.presence != podmanUnknown || len(got.inspect) != 0 {
		t.Fatal("late cancellation became present")
	}
}

func TestPodmanObservationSequencesAndSnapshotLimits(t *testing.T) {
	p, container, volume := observationFixture(t)
	for _, isVolume := range []bool{false, true} {
		for _, fault := range []string{"present", "absent", "inspect404", "inspect-error", "inspect-policy", "final404", "initial-error", "final-error", "binding-pre", "binding-post", "state-or-generation-changed"} {
			t.Run(fmt.Sprintf("volume=%v/%s", isVolume, fault), func(t *testing.T) {
				calls, bindings := 0, 0
				original := append([]byte(nil), container...)
				if isVolume {
					original = append([]byte(nil), volume...)
				}
				o := podmanObserver{current: func(context.Context) error {
					bindings++
					if fault == "binding-pre" || fault == "binding-post" && bindings == 2 {
						return Err
					}
					return nil
				}, read: func(ctx context.Context, op podmanOp, target string) (int, []byte, error) {
					calls++
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 10*time.Second {
						t.Error("whole observation unbounded")
					}
					exists, inspect := podmanObserveContainerExists, podmanObserveContainerInspect
					want := p.container
					if isVolume {
						exists, inspect = podmanObserveVolumeExists, podmanObserveVolumeInspect
						want = p.volume
					}
					if target != want || calls == 2 && op != inspect || calls != 2 && op != exists {
						t.Error("unexpected read sequence")
					}
					if calls == 1 && fault == "absent" {
						return 404, observationAbsent(isVolume), nil
					}
					if calls == 1 && fault == "initial-error" || calls == 3 && fault == "final-error" {
						return 404, observationAbsent(isVolume), Err
					}
					if calls == 2 {
						switch fault {
						case "inspect404":
							return 404, observationAbsent(isVolume), nil
						case "inspect-error":
							return 200, original, Err
						case "inspect-policy":
							return 200, []byte(`{}`), nil
						}
						return 200, original, nil
					}
					if calls == 3 && fault == "final404" {
						return 404, observationAbsent(isVolume), nil
					}
					if calls == 3 && fault == "state-or-generation-changed" {
						for i := range original {
							original[i] = 'x'
						}
					} // Simulate a changed later object, without changing the retained inspect copy.
					return 204, nil, nil
				}}
				var got podmanObservation
				var e error
				if isVolume {
					got, e = o.volume(context.Background(), p)
				} else {
					got, e = o.container(context.Background(), p)
				}
				switch fault {
				case "present", "state-or-generation-changed":
					want := container
					if isVolume {
						want = volume
					}
					if e != nil || got.presence != podmanPresent || calls != 3 || bindings != 2 || !bytes.Equal(got.inspect, want) {
						t.Fatal("inspect snapshot changed or sequence failed", got.presence, e)
					}
				case "absent":
					if e != nil || got.presence != podmanAbsent || calls != 1 || bindings != 2 || len(got.inspect) != 0 {
						t.Fatal("qualified API absence", got.presence, e)
					}
				default:
					if e == nil || got.presence != podmanUnknown || got.state != "" || len(got.inspect) != 0 || len(got.absence) != 0 {
						t.Fatal("failure leaked a positive/partial snapshot", got.presence, e)
					}
				}
			})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	o := podmanObserver{current: func(context.Context) error { return nil }, read: func(ctx context.Context, _ podmanOp, _ string) (int, []byte, error) {
		<-ctx.Done()
		return 0, nil, ctx.Err()
	}}
	if got, e := o.container(ctx, p); e == nil || got.presence != podmanUnknown {
		t.Fatal("deadline became presence")
	}
	if got, e := observePodmanContainer(context.Background(), nil, v2TestBinding(), p.container); e == nil || got.presence != podmanUnknown {
		t.Fatal("metadata selected an API")
	}
	if got, e := observePodmanVolume(context.Background(), nil, v2TestBinding()); e == nil || got.presence != podmanUnknown {
		t.Fatal("metadata selected a volume API")
	}
}

func TestPodmanObservationStateAndStaticPolicyRefusals(t *testing.T) {
	p, original, _ := observationFixture(t)
	for _, status := range []string{"created", "running", "paused", "exited"} {
		value, _ := podmanJSON(original)
		c := podmanObject(value)
		s := podmanObject(c["State"])
		s["Status"], s["Running"], s["Paused"], s["Pid"] = status, status == "running", status == "paused", json.Number("0")
		if status == "running" || status == "paused" {
			s["Pid"] = json.Number("42")
		}
		base, _ := json.Marshal(c)
		if got, e := podmanObservedContainerState(base, p); e != nil || got != status {
			t.Fatal("synthetic state tuple", status, e)
		}
		for _, change := range []func(map[string]any){
			func(c map[string]any) { delete(c, "Name") },
			func(c map[string]any) { c["Name"] = "foreign" },
			func(c map[string]any) { c["Id"] = strings.Repeat("e", 64) },
			func(c map[string]any) { c["Image"] = strings.Repeat("e", 64) },
			func(c map[string]any) { c["Path"] = "/bin/sh" },
			func(c map[string]any) { c["Args"] = []string{"3600", "extra"} },
			func(c map[string]any) {
				podmanObject(c["Config"])["Labels"] = map[string]string{p.label: strings.Repeat("e", 32)}
			},
			func(c map[string]any) { podmanObject(c["Config"])["Env"] = []string{"PROJECT_SECRET=synthetic-model"} },
			func(c map[string]any) { podmanObject(c["Config"])["User"] = "0:0" },
			func(c map[string]any) { podmanObject(c["HostConfig"])["Privileged"] = true },
			func(c map[string]any) { podmanObject(c["HostConfig"])["Memory"] = json.Number("0") },
			func(c map[string]any) { podmanObject(c["HostConfig"])["NetworkMode"] = "host" },
			func(c map[string]any) { podmanObject(c["HostConfig"])["Binds"] = []string{"/owner:/work:rw"} },
		} {
			v, _ := podmanJSON(base)
			changed := podmanObject(v)
			change(changed)
			raw, _ := json.Marshal(changed)
			if _, e := podmanObservedContainerState(raw, p); e == nil {
				t.Fatal("static policy skipped in state", status)
			}
		}
		for _, key := range []string{"Status", "Running", "Paused", "Restarting", "Dead", "OOMKilled", "Error", "Pid"} {
			for _, fault := range []string{"missing", "null", "type"} {
				v, _ := podmanJSON(base)
				changed := podmanObject(v)
				state := podmanObject(changed["State"])
				switch fault {
				case "missing":
					delete(state, key)
				case "null":
					state[key] = nil
				case "type":
					state[key] = map[string]any{"not": "state type"}
				}
				raw, _ := json.Marshal(changed)
				if _, e := podmanObservedContainerState(raw, p); e == nil {
					t.Fatal("missing/coerced state accepted", status, key, fault)
				}
			}
		}
		if status != "created" && validatePodmanInspection(append(append([]byte{'['}, base...), ']'), p) == nil {
			t.Fatal("create gate weakened for live/exited state")
		}
	}
	for _, status := range []string{"initialized", "stopped", "stopping", "removing", "unknown", "", "RUNNING"} {
		v, _ := podmanJSON(original)
		c := podmanObject(v)
		podmanObject(c["State"])["Status"] = status
		raw, _ := json.Marshal(c)
		if _, e := podmanObservedContainerState(raw, p); e == nil {
			t.Fatal("unqualified state accepted", status)
		}
	}
	for _, pid := range []any{json.Number("-1"), json.Number("0.0"), json.Number("4.2e1"), json.Number("2147483648"), "42", true} {
		v, _ := podmanJSON(original)
		c := podmanObject(v)
		podmanObject(c["State"])["Pid"] = pid
		raw, _ := json.Marshal(c)
		if _, e := podmanObservedContainerState(raw, p); e == nil {
			t.Fatal("noncanonical/wrong PID accepted")
		}
	}
}

func TestPodmanObservationCreatedGateDifferential(t *testing.T) {
	cases := 0
	compare := func(raw []byte, p podmanProfile) {
		t.Helper()
		cases++
		if (validatePodmanInspection(raw, p) == nil) != (preObservationCreatedInspection(raw, p) == nil) {
			t.Fatal("created acceptance changed during extraction", cases)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-"+arch+"-discovery.json"))
		for _, key := range []string{"guard_inspect", "writer_inspect", "reader_inspect"} {
			p, raw := podmanExpected(t, capture, key)
			compare(raw, p)
			object := podmanOne(raw)
			paths := [][]string{}
			var walk func(map[string]any, []string)
			walk = func(m map[string]any, prefix []string) {
				for key, value := range m {
					path := append(append([]string(nil), prefix...), key)
					paths = append(paths, path)
					if child, ok := value.(map[string]any); ok {
						walk(child, path)
					}
				}
			}
			walk(object, nil)
			for _, path := range paths {
				for _, fault := range []string{"missing", "null", "type"} {
					copy := podmanOne(raw)
					m := copy
					for _, part := range path[:len(path)-1] {
						m = podmanObject(m[part])
					}
					last := path[len(path)-1]
					switch fault {
					case "missing":
						delete(m, last)
					case "null":
						m[last] = nil
					case "type":
						m[last] = []any{map[string]any{"synthetic": "wrong field type"}}
					}
					changed, _ := json.Marshal([]any{copy})
					compare(changed, p)
				}
			}
		}
	}
	p, model, _ := observationFixture(t)
	compare(append(append([]byte{'['}, model...), ']'), p)
	if cases < 1000 {
		t.Fatal("differential corpus unexpectedly small", cases)
	}
	t.Logf("differential_created_cases=%d", cases)
}
