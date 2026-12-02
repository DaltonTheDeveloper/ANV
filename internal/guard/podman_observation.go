package guard

// API declarations only. These observations are not native custody, quiescence,
// volume generation, request completion, a barrier or permission to mutate.
import (
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

type podmanPresence uint8

const (
	podmanUnknown podmanPresence = iota
	podmanPresent
	podmanAbsent
)

func (p podmanPresence) String() string {
	switch p {
	case podmanPresent:
		return "present"
	case podmanAbsent:
		return "absent"
	default:
		return "unknown"
	}
}

type podmanObservation struct {
	presence         podmanPresence
	state            string // the validated inspect snapshot, never a stable-current-state claim
	inspect, absence []byte // private caller-owned copies; never a journal payload
}

func podmanObservationOperation(op podmanOp) bool {
	switch op {
	case podmanObserveContainerExists, podmanObserveContainerInspect, podmanObserveVolumeExists, podmanObserveVolumeInspect:
		return true
	default:
		return false
	}
}
func podmanObservationHeaders(r *http.Response) error {
	if len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Content-Type")) > 1 {
		return Err
	}
	if r.StatusCode == 204 {
		lengths := r.Header.Values("Content-Length")
		if len(lengths) > 1 || len(lengths) == 1 && lengths[0] != "0" || len(r.TransferEncoding) != 0 {
			return Err
		}
		return nil // Native204 has no JSON body/type.
	}
	if r.StatusCode != 200 && r.StatusCode != 404 || len(r.Header.Values("Content-Type")) != 1 {
		return Err
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) > 1 {
		return Err
	}
	if len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return Err
	}
	return nil
}
func qualifiedPodmanAbsence(op podmanOp, raw []byte) error {
	if len(raw) == 0 || len(raw) > 65536 {
		return Err
	}
	cause := ""
	switch op {
	case podmanObserveContainerExists, podmanPreallocateContainerAbsent:
		cause = "no such container"
	case podmanObserveVolumeExists:
		cause = "no such volume"
	default:
		return Err
	}
	v, e := podmanJSON(raw)
	m := podmanObject(v)
	if e != nil || len(raw) > 65536 || len(m) != 3 || !podmanFields(m, map[string]any{"response": json.Number("404"), "cause": cause}) {
		return Err
	}
	message, ok := m["message"].(string)
	if !ok || len(message) > 4096 || strings.TrimSpace(message) == "" {
		return Err
	}
	return nil
}

func podmanObservedContainerState(raw []byte, p podmanProfile) (string, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return "", Err
	}
	v, e := podmanJSON(raw)
	c := podmanObject(v)
	if e != nil || !p.workspace || p.label != "org.anv.run" || p.readOnlyVolume || p.volume != "anv-work-"+p.transaction || !podmanFields(c, map[string]any{"Name": "anv-" + p.transaction}) || validatePodmanObjectPolicy(c, p) != nil {
		return "", Err
	}
	s := podmanObject(c["State"])
	if !podmanFields(s, map[string]any{"Restarting": false, "Dead": false, "Error": ""}) {
		return "", Err
	}
	status, ok := s["Status"].(string)
	if !ok {
		return "", Err
	}
	pidText, ok := s["Pid"].(json.Number)
	if !ok {
		return "", Err
	}
	pid, e := strconv.ParseInt(string(pidText), 10, 32)
	if e != nil || pid < 0 || strconv.FormatInt(pid, 10) != string(pidText) {
		return "", Err
	}
	oom, ok := s["OOMKilled"].(bool)
	if !ok || oom && status != "exited" {
		return "", Err
	}
	running, paused := false, false
	switch status {
	case "created", "exited":
		if pid != 0 {
			return "", Err
		}
	case "running":
		if pid <= 1 {
			return "", Err
		}
		running = true
	case "paused":
		if pid <= 1 {
			return "", Err
		}
		paused = true
	default:
		return "", Err // Initialized/stopped/stopping/removing are unqualified.
	}
	if !podmanFields(s, map[string]any{"Running": running, "Paused": paused}) {
		return "", Err
	}
	return status, nil
}

type podmanObserver struct {
	current func(context.Context) error
	read    func(context.Context, podmanOp, string) (int, []byte, error)
}

func (o podmanObserver) resource(ctx context.Context, exists, inspect podmanOp, target string, validate func([]byte) (string, error)) (podmanObservation, error) {
	if o.current == nil || o.read == nil || validate == nil || ctx.Err() != nil {
		return podmanObservation{}, Err
	}
	if !(exists == podmanObserveContainerExists && inspect == podmanObserveContainerInspect || exists == podmanObserveVolumeExists && inspect == podmanObserveVolumeInspect) {
		return podmanObservation{}, Err
	}
	if method, _, _, mutation := podmanEndpoint(exists, target); method != "GET" || mutation {
		return podmanObservation{}, Err
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if o.current(child) != nil {
		return podmanObservation{}, Err
	}
	status, raw, e := o.read(child, exists, target)
	if e != nil || len(raw) > 65536 {
		return podmanObservation{}, Err
	}
	if status == 404 {
		copy := append([]byte(nil), raw...)
		if qualifiedPodmanAbsence(exists, copy) != nil || o.current(child) != nil || child.Err() != nil {
			return podmanObservation{}, Err
		}
		return podmanObservation{presence: podmanAbsent, absence: copy}, nil
	}
	if status != 204 || len(raw) != 0 {
		return podmanObservation{}, Err
	}
	status, raw, e = o.read(child, inspect, target)
	if e != nil || status != 200 || len(raw) > 65536 {
		return podmanObservation{}, Err
	}
	snapshot := append([]byte(nil), raw...)
	state, e := validate(snapshot)
	if e != nil {
		return podmanObservation{}, Err
	}
	status, raw, e = o.read(child, exists, target)
	if e != nil || status != 204 || len(raw) != 0 || o.current(child) != nil || child.Err() != nil {
		return podmanObservation{}, Err
	}
	return podmanObservation{presence: podmanPresent, state: state, inspect: snapshot}, nil
}
func (o podmanObserver) container(ctx context.Context, p podmanProfile) (podmanObservation, error) {
	return o.resource(ctx, podmanObserveContainerExists, podmanObserveContainerInspect, p.container, func(raw []byte) (string, error) { return podmanObservedContainerState(raw, p) })
}
func (o podmanObserver) volume(ctx context.Context, p podmanProfile) (podmanObservation, error) {
	return o.resource(ctx, podmanObserveVolumeExists, podmanObserveVolumeInspect, p.volume, func(raw []byte) (string, error) {
		if p.label != "org.anv.run" || p.volume != "anv-work-"+p.transaction {
			return "", Err
		}
		wrapped := append(append([]byte{'['}, raw...), ']')
		return "", validatePodmanVolume(wrapped, p.volume, p.label, p.transaction, p.mountpoint)
	})
}

func boundPodmanObserver(a *podmanAPI, b v2Binding) podmanObserver {
	return podmanObserver{current: func(ctx context.Context) error {
		actual, e := makeV2Binding(ctx, a, b.Image, b.Transaction)
		if e != nil || actual != b {
			return Err
		}
		return nil
	}, read: func(ctx context.Context, op podmanOp, target string) (int, []byte, error) {
		if !podmanObservationOperation(op) {
			return 0, nil, Err
		}
		return a.operation(ctx, op, target, nil)
	}}
}
func podmanObservationProfile(a *podmanAPI, b v2Binding, cid string) (podmanProfile, error) {
	if a == nil || a.provision == nil || !b.valid() {
		return podmanProfile{}, Err
	}
	volume := "anv-work-" + b.Transaction
	return podmanProfile{container: cid, image: strings.TrimPrefix(b.Image, "sha256:"), transaction: b.Transaction, label: "org.anv.run", ociRuntime: a.provision.profile.Tools["runtime"].Path, volume: volume, mountpoint: path.Join(a.provision.path, "graph/volumes", volume, "_data"), workspace: true}, nil
}
func observePodmanContainer(ctx context.Context, a *podmanAPI, b v2Binding, cid string) (podmanObservation, error) {
	if !regexpContainerID(cid) {
		return podmanObservation{}, Err
	}
	p, e := podmanObservationProfile(a, b, cid)
	if e != nil {
		return podmanObservation{}, Err
	}
	return boundPodmanObserver(a, b).container(ctx, p)
}
func observePodmanVolume(ctx context.Context, a *podmanAPI, b v2Binding) (podmanObservation, error) {
	p, e := podmanObservationProfile(a, b, "")
	if e != nil {
		return podmanObservation{}, Err
	}
	return boundPodmanObserver(a, b).volume(ctx, p)
}
