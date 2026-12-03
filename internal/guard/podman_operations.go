package guard

// Closed, source-free lifecycle primitives for the controlled native service.
// These are not a runtimeClient, public endpoint, or workspace admission. An
// unacknowledged create must remain unresolved; absence cannot settle a request
// that the server may still commit after the client deadline.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
)

var errPodmanMutationUnknown = errors.New("guard refused: controlled Podman mutation outcome unresolved")

// Only internal closed labels enter stage. Carrying the label separately lets
// callers preserve their original refusal sentinel without rendering a raw
// transport/provider/guest error or adding it to the errors.Is authority chain.
type podmanFailureStage struct {
	base    error
	stage   string
	display error // optional closed label; the original identity stays in base
}

func (e *podmanFailureStage) Error() string {
	base := e.base
	if e.display != nil {
		base = e.display
	}
	return fmt.Sprintf("%v: %s", base, e.stage)
}
func (e *podmanFailureStage) Unwrap() error { return e.base }

func podmanOperationFailure(base error, stage string) error {
	return &podmanFailureStage{base: base, stage: stage}
}

// Retain every original errors.Is identity without rendering an arbitrary
// lower error's text. Only closed source labels enter stage/display.
func podmanClosedFailure(cause error, stage string) error {
	display := Err
	if errors.Is(cause, errPodmanMutationUnknown) {
		display = errPodmanMutationUnknown
	}
	var lower *podmanFailureStage
	if errors.As(cause, &lower) {
		stage += ": " + lower.stage
	}
	return &podmanFailureStage{base: cause, stage: stage, display: display}
}

func podmanStageFailure(base error, stage string, cause error) error {
	var lower *podmanFailureStage
	if errors.As(cause, &lower) {
		stage += ": " + lower.stage // no raw cause text or extra wrapped sentinel
	}
	return podmanOperationFailure(base, stage)
}

// Closed labels only: no endpoint, provider text, response or wrapped raw error.
// Classification never settles an unknown mutation or permits a retry.
func podmanHTTPTransportStage(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "HTTP exchange context expired"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "HTTP exchange transport timeout"
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "HTTP exchange transport unexpected EOF"
	}
	if errors.Is(err, io.EOF) {
		return "HTTP exchange transport EOF"
	}
	if errors.Is(err, Err) {
		return "HTTP exchange transport guard refusal"
	}
	var operation *net.OpError
	if errors.As(err, &operation) {
		switch operation.Op {
		case "dial", "read", "write":
			return "HTTP exchange transport " + operation.Op
		}
	}
	return "HTTP exchange transport"
}

type podmanOp uint8

const (
	podmanImageRead podmanOp = iota
	podmanVolumeExists
	podmanContainerExists
	podmanVolumeCreate
	podmanContainerCreate
	podmanContainerStart
	podmanContainerPause
	podmanContainerUnpause
	podmanContainerRemove
	podmanVolumeRemove
	podmanExecCreate
	podmanExecInspect
	podmanObserveContainerExists
	podmanObserveContainerInspect
	podmanObserveVolumeExists
	podmanObserveVolumeInspect
	podmanPreallocateContainerAbsent
	podmanExecResize
)

func podmanEndpoint(op podmanOp, target string) (method, resource string, status int, mutation bool) {
	switch op {
	case podmanImageRead:
		if regexpContainerID(target) {
			return "GET", "images/" + target + "/json", 200, false
		}
	case podmanVolumeExists:
		if kernelVolumeName(target) {
			return "GET", "volumes/" + target + "/exists", 204, false
		}
	case podmanContainerExists:
		if regexpContainerID(target) || strings.HasPrefix(target, "anv-") && podmanTransaction("org.anv.run", strings.TrimPrefix(target, "anv-")) {
			return "GET", "containers/" + target + "/exists", 204, false
		}
	case podmanVolumeCreate:
		if target == "" {
			return "POST", "volumes/create", 201, true
		}
	case podmanContainerCreate:
		if target == "" {
			return "POST", "containers/create", 201, true
		}
	case podmanContainerStart, podmanContainerPause, podmanContainerUnpause:
		if regexpContainerID(target) {
			action := map[podmanOp]string{podmanContainerStart: "start", podmanContainerPause: "pause", podmanContainerUnpause: "unpause"}[op]
			return "POST", "containers/" + target + "/" + action, 204, true
		}
	case podmanContainerRemove:
		if regexpContainerID(target) {
			return "DELETE", "containers/" + target + "?depend=false&force=true&ignore=false&timeout=0&volumes=false", 200, true
		}
	case podmanVolumeRemove:
		if kernelVolumeName(target) {
			return "DELETE", "volumes/" + target + "?force=false", 204, true
		}
	case podmanExecCreate:
		if regexpContainerID(target) {
			return "POST", "containers/" + target + "/exec", 201, true
		}
	case podmanExecInspect:
		if regexpContainerID(target) {
			return "GET", "exec/" + target + "/json", 200, false
		}
	case podmanExecResize:
		if regexpContainerID(target) {
			return "POST", "exec/" + target + "/resize", 201, true
		}
	case podmanObserveContainerExists:
		if regexpContainerID(target) {
			return "GET", "containers/" + target + "/exists?external=false", 204, false
		}
	case podmanObserveContainerInspect:
		if regexpContainerID(target) {
			return "GET", "containers/" + target + "/json", 200, false
		}
	case podmanObserveVolumeExists, podmanObserveVolumeInspect:
		if strings.HasPrefix(target, "anv-work-") && podmanTransaction("org.anv.run", strings.TrimPrefix(target, "anv-work-")) {
			if op == podmanObserveVolumeExists {
				return "GET", "volumes/" + target + "/exists", 204, false
			}
			return "GET", "volumes/" + target + "/json", 200, false
		}
	case podmanPreallocateContainerAbsent:
		if strings.HasPrefix(target, "anv-") && podmanTransaction("org.anv.run", strings.TrimPrefix(target, "anv-")) {
			return "GET", "containers/" + target + "/exists?external=false", 204, false
		}
	}
	return "", "", 0, false
}

// Every operation opens a fresh authenticated actual request connection. There
// are no redirects, proxy, TCP fallback, automatic operation retries or request
// idempotency headers. A transport/status/body/postidentity failure after a
// mutation starts is explicitly ambiguous, never a successful rollback.
func podmanExchange(ctx context.Context, op podmanOp, target string, body []byte, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) (int, []byte, error) {
	method, resource, want, mutation := podmanEndpoint(op, target)
	if method == "" || len(body) > 16384 || current(ctx) != nil || ctx.Err() != nil {
		return 0, nil, Err
	}
	if op == podmanExecResize {
		value, e := podmanJSON(body)
		object := podmanObject(value)
		if e != nil || len(object) != 2 {
			return 0, nil, Err
		}
		var sizes [2]int
		for index, key := range []string{"h", "w"} {
			number, ok := object[key].(json.Number)
			if !ok {
				return 0, nil, Err
			}
			parsed, e := number.Int64()
			if e != nil || parsed < 1 || parsed > 65535 || strconv.FormatInt(parsed, 10) != string(number) {
				return 0, nil, Err
			}
			sizes[index] = int(parsed)
		}
		resource += "?h=" + strconv.Itoa(sizes[0]) + "&w=" + strconv.Itoa(sizes[1])
		body = nil // resize has a fixed query and an empty wire body
	} else if op == podmanVolumeCreate || op == podmanContainerCreate || op == podmanExecCreate {
		v, e := podmanJSON(body)
		if e != nil || podmanObject(v) == nil {
			return 0, nil, Err
		}
	} else if len(body) != 0 {
		return 0, nil, Err
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	headerTimeout := 3 * time.Second
	if op == podmanContainerRemove {
		// DELETE performs actual teardown before replying. Let this fixed op use
		// its existing whole 10-second request context for headers and body;
		// a 3-second header-only timer can abandon a still-bounded teardown.
		// A timeout remains unknown and never authorizes another DELETE.
		headerTimeout = 0
	}
	transport := &http.Transport{DialContext: dial, Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: headerTimeout}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return Err }}
	req, e := http.NewRequestWithContext(child, method, "http://anv.invalid/v4.9.3/libpod/"+resource, bytes.NewReader(body))
	if e != nil {
		return 0, nil, Err
	}
	if len(body) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	failure := Err
	if mutation {
		failure = errPodmanMutationUnknown
	}
	response, e := client.Do(req)
	if e != nil {
		return 0, nil, podmanOperationFailure(failure, podmanHTTPTransportStage(child, e))
	}
	defer response.Body.Close()
	b, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if len(b) > 65536 {
		return response.StatusCode, nil, podmanOperationFailure(failure, "HTTP response body bound")
	}
	if e != nil {
		// A bounded candidate receipt can aid exact reconciliation, but the
		// error remains mandatory and the bytes grant no execution authority.
		return response.StatusCode, b, podmanOperationFailure(failure, "HTTP response body read")
	}
	if response.Header.Get("Content-Encoding") != "" {
		return response.StatusCode, b, podmanOperationFailure(failure, "HTTP response encoding")
	}
	if current(child) != nil {
		return response.StatusCode, b, podmanOperationFailure(failure, "HTTP response postidentity")
	}
	if podmanObservationOperation(op) || op == podmanPreallocateContainerAbsent {
		if podmanObservationHeaders(response) != nil {
			return response.StatusCode, nil, Err
		}
		if response.StatusCode == 404 && (op == podmanObserveContainerExists || op == podmanObserveVolumeExists || op == podmanPreallocateContainerAbsent) {
			if qualifiedPodmanAbsence(op, b) != nil {
				return 0, nil, Err
			}
			return 404, b, nil
		}
	}
	if response.StatusCode == 404 && (op == podmanVolumeExists || op == podmanContainerExists) {
		v, e := podmanJSON(b)
		if e != nil || !podmanFields(podmanObject(v), map[string]any{"response": json.Number("404")}) {
			return 0, nil, Err
		}
		return 404, nil, nil
	}
	if response.StatusCode != want {
		return response.StatusCode, b, podmanOperationFailure(failure, "HTTP response status")
	}
	if want == 204 || op == podmanExecResize {
		if len(b) != 0 {
			return 0, nil, podmanOperationFailure(failure, "HTTP response expected empty body")
		}
	} else if _, e := podmanJSON(b); e != nil {
		return response.StatusCode, b, podmanOperationFailure(failure, "HTTP response JSON")
	}
	return want, b, nil
}

func (a *podmanAPI) operation(ctx context.Context, op podmanOp, target string, input any) (int, []byte, error) {
	return podmanOperation(ctx, op, target, input, a.dial, a.current)
}

func podmanOperation(ctx context.Context, op podmanOp, target string, input any, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) (int, []byte, error) {
	var body []byte
	if input != nil {
		var e error
		body, e = json.Marshal(input)
		if e != nil {
			return 0, nil, Err
		}
	}
	return podmanExchange(ctx, op, target, body, dial, current)
}

func validatePodmanImage(raw []byte, id, arch string) error {
	v, e := podmanJSON(raw)
	i := podmanObject(v)
	if e != nil || !regexpContainerID(id) || (arch != "amd64" && arch != "arm64") || !podmanFields(i, map[string]any{"Id": id, "Os": "linux", "Architecture": arch}) {
		return Err
	}
	c := podmanObject(i["Config"])
	if !podmanStrings(c["Env"], []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}) {
		return Err
	}
	if v, exists := c["Volumes"]; exists && v != nil && !reflect.DeepEqual(v, map[string]any{}) {
		return Err
	}
	if v, exists := c["OnBuild"]; exists && v != nil && !reflect.DeepEqual(v, []any{}) {
		return Err
	}
	if v, exists := c["Healthcheck"]; exists && v != nil {
		return Err
	}
	return nil
}

type podmanVolumeSpec struct {
	Name, Driver   string
	Labels         map[string]string
	Options        map[string]string
	IgnoreIfExists bool
}
type podmanNamespace struct {
	Mode  string `json:"nsmode"`
	Value string `json:"value"`
}
type podmanNamedVolume struct {
	Name, Dest  string
	Options     []string
	IsAnonymous bool
	SubPath     string
}
type podmanContainerSpec struct {
	Name            string              `json:"name"`
	Image           string              `json:"image"`
	Entrypoint      []string            `json:"entrypoint"`
	Command         []string            `json:"command"`
	EnvHost         bool                `json:"env_host"`
	HTTPProxy       bool                `json:"httpproxy"`
	UnsetEnvAll     bool                `json:"unsetenvall"`
	Env             map[string]string   `json:"env"`
	Labels          map[string]string   `json:"labels"`
	User            string              `json:"user"`
	CapDrop         []string            `json:"cap_drop"`
	NoNewPrivileges bool                `json:"no_new_privileges"`
	Privileged      bool                `json:"privileged"`
	ReadOnly        bool                `json:"read_only_filesystem"`
	ReadWriteTmpfs  bool                `json:"read_write_tmpfs"`
	PID             podmanNamespace     `json:"pidns"`
	UTS             podmanNamespace     `json:"utsns"`
	IPC             podmanNamespace     `json:"ipcns"`
	Cgroup          podmanNamespace     `json:"cgroupns"`
	UserNS          podmanNamespace     `json:"userns"`
	Network         podmanNamespace     `json:"netns"`
	Resources       any                 `json:"resource_limits"`
	WorkDir         string              `json:"work_dir"`
	Hostname        string              `json:"hostname"`
	Log             any                 `json:"log_configuration"`
	Runtime         string              `json:"oci_runtime"`
	Systemd         string              `json:"systemd"`
	Notify          string              `json:"sdnotifyMode"`
	Health          any                 `json:"healthconfig"`
	Volumes         []podmanNamedVolume `json:"volumes"`
}

// Only the fixed source-free sleeping workspace is created here. Coding exec,
// archive streams, private journal and production selectors are still pending.
type podmanLifecycle struct {
	api                                               *podmanAPI
	image, transaction, name, volume, mountpoint, cid string
	volumeAttempted, containerAttempted               bool
	volumeAcknowledged, containerAcknowledged         bool
	candidateCID                                      string // untrusted receipt; never action authority
	execBlocked                                       bool   // unknown exec forbids a replacement command
	createPrepared                                    bool
	journaled                                         bool // immutable mode: never legacy cleanup/fallback
	// Production provider construction pins this to api.dial. Internal actual
	// fixtures may tee that same authenticated connection; no user input selects
	// a dialer, endpoint or routing path.
	requestDial func(context.Context, string, string) (net.Conn, error)
}

func (w *podmanLifecycle) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if w.requestDial != nil {
		if !w.journaled {
			return nil, Err
		}
		return w.requestDial(ctx, network, address)
	}
	return w.api.dial(ctx, network, address)
}

func (w *podmanLifecycle) operation(ctx context.Context, op podmanOp, target string, input any) (int, []byte, error) {
	return podmanOperation(ctx, op, target, input, w.dial, w.api.current)
}

func podmanCandidateCID(b []byte) string {
	v, e := podmanJSON(b)
	id, ok := podmanObject(v)["Id"].(string)
	if e == nil && ok && regexpContainerID(id) {
		return id
	}
	return ""
}

func newPodmanLifecycle(a *podmanAPI, id, transaction string) (*podmanLifecycle, error) {
	if a == nil || a.provision == nil || !imageID.MatchString(id) || !podmanTransaction("org.anv.run", transaction) {
		return nil, Err
	}
	return &podmanLifecycle{api: a, image: strings.TrimPrefix(id, "sha256:"), transaction: transaction, name: "anv-" + transaction, volume: "anv-work-" + transaction, mountpoint: path.Join(a.provision.path, "graph/volumes", "anv-work-"+transaction, "_data")}, nil
}
func (w *podmanLifecycle) spec() podmanContainerSpec {
	private := podmanNamespace{Mode: "private"}
	return podmanContainerSpec{Name: w.name, Image: w.image, Entrypoint: []string{"/bin/sleep"}, Command: []string{"3600"}, UnsetEnvAll: true,
		Env: map[string]string{"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/work/.anv-home", "TMPDIR": "/work/.anv-tmp", "HOSTNAME": "anv"}, Labels: map[string]string{"org.anv.run": w.transaction}, User: "65534:65534", CapDrop: []string{"ALL"}, NoNewPrivileges: true, ReadOnly: true,
		PID: private, UTS: private, IPC: podmanNamespace{Mode: "none"}, Cgroup: private, UserNS: podmanNamespace{Mode: "host"}, Network: podmanNamespace{Mode: "none"},
		Resources: map[string]any{"memory": map[string]int64{"limit": 268435456}, "cpu": map[string]uint64{"period": 100000, "quota": 100000}, "pids": map[string]int64{"limit": 64}}, WorkDir: "/work", Hostname: "anv", Log: map[string]string{"driver": "none"}, Runtime: w.api.provision.profile.Tools["runtime"].Path, Systemd: "false", Notify: "ignore", Health: map[string]any{"Test": []string{"NONE"}}, Volumes: []podmanNamedVolume{{Name: w.volume, Dest: "/work", Options: []string{"rw", "nocopy", "rprivate", "nosuid", "nodev"}}}}
}
func (w *podmanLifecycle) profile() podmanProfile {
	return podmanProfile{container: w.cid, image: w.image, transaction: w.transaction, label: "org.anv.run", ociRuntime: w.api.provision.profile.Tools["runtime"].Path, volume: w.volume, mountpoint: w.mountpoint, workspace: true}
}
func (w *podmanLifecycle) checkVolume(ctx context.Context) error {
	b, e := w.api.readVolume(ctx, w.volume)
	if e != nil || validatePodmanVolume(append(append([]byte{'['}, b...), ']'), w.volume, "org.anv.run", w.transaction, w.mountpoint) != nil {
		return Err
	}
	return nil
}
func (w *podmanLifecycle) create(ctx context.Context) error {
	if w.journaled {
		return Err
	}
	if e := w.prepareCreate(ctx); e != nil {
		return e
	}
	if e := w.createVolume(ctx); e != nil {
		return e
	}
	return w.createContainer(ctx)
}

// Read-only preflight and the two fixed allocations are separate so a future
// provider can durably gate each actual POST. These helpers alone are not a
// journaled provider and never infer durable ACK from in-memory receipt flags.
func (w *podmanLifecycle) prepareCreate(ctx context.Context) error {
	if w.journaled {
		return Err
	}
	return w.prepareCreateMode(ctx, false)
}

func (w *podmanLifecycle) prepareCreateStrict(ctx context.Context) error {
	if !w.journaled {
		return Err
	}
	return w.prepareCreateMode(ctx, true)
}

func (w *podmanLifecycle) prepareCreateMode(ctx context.Context, strict bool) error {
	if w.volumeAttempted || w.containerAttempted {
		return Err
	}
	version, ve := w.api.readService(ctx, "version")
	info, ie := w.api.readService(ctx, "info")
	if ve != nil {
		return podmanStageFailure(Err, "controlled Podman operation readiness version read", ve)
	}
	if ie != nil {
		return podmanStageFailure(Err, "controlled Podman operation readiness info read", ie)
	}
	if podmanAPIReadiness(version, info, w.api.provision) != nil {
		return workRefused("controlled Podman operation readiness policy")
	}
	_, b, e := w.operation(ctx, podmanImageRead, w.image, nil)
	if e != nil || validatePodmanImage(b, w.image, w.api.provision.profile.Arch) != nil {
		return workRefused("controlled Podman image policy")
	}
	volumeExists, containerExists := podmanVolumeExists, podmanContainerExists
	if strict {
		volumeExists, containerExists = podmanObserveVolumeExists, podmanPreallocateContainerAbsent
	}
	for _, p := range []struct {
		op     podmanOp
		target string
	}{{volumeExists, w.volume}, {containerExists, w.name}} {
		status, _, e := w.operation(ctx, p.op, p.target, nil)
		if e != nil || status != 404 {
			return workRefused("controlled Podman create-only resource")
		}
	}
	w.createPrepared = true
	return nil
}

func (w *podmanLifecycle) createVolume(ctx context.Context) error {
	if !w.createPrepared || w.volumeAttempted || w.containerAttempted {
		return Err
	}
	w.volumeAttempted = true
	_, b, e := w.operation(ctx, podmanVolumeCreate, "", podmanVolumeSpec{Name: w.volume, Driver: "local", Labels: map[string]string{"org.anv.run": w.transaction}, Options: map[string]string{"type": "tmpfs", "device": "tmpfs", "o": workTmpfs}})
	if e != nil || validatePodmanVolume(append(append([]byte{'['}, b...), ']'), w.volume, "org.anv.run", w.transaction, w.mountpoint) != nil {
		return errPodmanMutationUnknown
	}
	w.volumeAcknowledged = true
	return nil
}

func (w *podmanLifecycle) createContainer(ctx context.Context) error {
	if !w.createPrepared || !w.volumeAttempted || !w.volumeAcknowledged || w.containerAttempted {
		return Err
	}
	if w.checkVolume(ctx) != nil {
		return Err
	}
	w.containerAttempted = true
	_, b, e := w.operation(ctx, podmanContainerCreate, "", w.spec())
	w.candidateCID = podmanCandidateCID(b)
	if e != nil {
		return errPodmanMutationUnknown
	}
	v, e := podmanJSON(b)
	m := podmanObject(v)
	cid, ok := m["Id"].(string)
	if e != nil || !ok || !regexpContainerID(cid) {
		return errPodmanMutationUnknown
	}
	// A validated receipt is retained even if policy later refuses, but is never
	// authority by itself: every subsequent action inspects exact ownership.
	w.cid = cid
	w.containerAcknowledged = true
	if warnings, present := m["Warnings"]; !present || warnings != nil && !reflect.DeepEqual(warnings, []any{}) {
		return Err
	}
	b, e = w.api.readContainer(ctx, w.cid)
	if e != nil || validatePodmanInspection(append(append([]byte{'['}, b...), ']'), w.profile()) != nil {
		return workRefused("controlled Podman created policy")
	}
	return w.owned(ctx)
}
func (w *podmanLifecycle) owned(ctx context.Context) error {
	if !w.containerAcknowledged || !regexpContainerID(w.cid) || w.checkVolume(ctx) != nil {
		return Err
	}
	b, e := w.api.readContainer(ctx, w.cid)
	v, pe := podmanJSON(b)
	c := podmanObject(v)
	if e != nil || pe != nil || !podmanFields(c, map[string]any{"Id": w.cid, "Image": w.image, "Name": w.name, "Pod": "", "IsInfra": false, "IsService": false, "Dependencies": []any{}}) || !podmanFields(podmanObject(podmanObject(c["Config"])["Labels"]), map[string]any{"org.anv.run": w.transaction}) || validatePodmanMounts(c, podmanObject(c["HostConfig"]), w.profile()) != nil {
		return Err
	}
	return nil
}
func (w *podmanLifecycle) transition(ctx context.Context, op podmanOp) error {
	if w.journaled {
		return Err
	}
	return w.transitionPrepared(ctx, op)
}

func (w *podmanLifecycle) transitionPrepared(ctx context.Context, op podmanOp) error {
	if op != podmanContainerStart && op != podmanContainerPause && op != podmanContainerUnpause {
		return Err
	}
	if w.owned(ctx) != nil {
		return workRefused("transition prepared owned resource")
	}
	if op == podmanContainerStart {
		b, e := w.api.readContainer(ctx, w.cid)
		if e != nil || validatePodmanInspection(append(append([]byte{'['}, b...), ']'), w.profile()) != nil {
			return workRefused("transition prepared start inspection")
		}
	}
	_, _, e := w.operation(ctx, op, w.cid, nil)
	return e
}
func (w *podmanLifecycle) remove(ctx context.Context) error {
	if w.journaled {
		return Err
	}
	// Never infer completion of an unknown create from a possibly premature404.
	if w.volumeAttempted && !w.volumeAcknowledged || w.containerAttempted && !w.containerAcknowledged {
		return errPodmanMutationUnknown
	}
	if e := w.removeContainer(ctx); e != nil {
		return e
	}

	if w.volumeAcknowledged {
		if w.checkVolume(ctx) != nil {
			return Err
		}
		if _, _, e := w.operation(ctx, podmanVolumeRemove, w.volume, nil); e != nil {
			return e
		}
		status, _, e := w.operation(ctx, podmanVolumeExists, w.volume, nil)
		if e != nil || status != 404 {
			return Err
		}
		w.volumeAcknowledged = false
		w.volumeAttempted = false
	}
	return nil
}

// In-process acknowledged-resource teardown only; not V2 recovery. Unknown
// allocation retains its barrier, and an already-absent CID still refuses.
func (w *podmanLifecycle) removeContainer(ctx context.Context) error {
	if w.journaled {
		return Err
	}
	if w.volumeAttempted && !w.volumeAcknowledged || w.containerAttempted && !w.containerAcknowledged {
		return errPodmanMutationUnknown
	}
	if w.containerAcknowledged {
		if w.owned(ctx) != nil {
			return Err
		}
		_, b, e := w.operation(ctx, podmanContainerRemove, w.cid, nil)
		v, pe := podmanJSON(b)
		r, ok := v.([]any)
		if e != nil || pe != nil || !ok || len(r) != 1 || !podmanFields(podmanObject(r[0]), map[string]any{"Id": w.cid}) {
			if e != nil {
				return fmt.Errorf("%w: container remove exchange: %w", errPodmanMutationUnknown, e)
			}
			return podmanOperationFailure(errPodmanMutationUnknown, "container remove receipt shape or identity")
		}
		if problem, present := podmanObject(r[0])["Err"]; present && problem != nil {
			return podmanOperationFailure(errPodmanMutationUnknown, "container remove receipt error field")
		}
		status, _, e := w.operation(ctx, podmanContainerExists, w.cid, nil)
		if e != nil || status != 404 {
			return Err
		}
		w.containerAcknowledged = false
		w.containerAttempted = false
	}
	return nil
}
