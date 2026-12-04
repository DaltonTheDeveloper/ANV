package guard

// The native Unix API transport authenticates the connection that will carry
// each request. It is an administrator client, never a proxy or agent endpoint.
// Only bounded read-only service and internal known-resource checks are exposed.
import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

type podmanPeer struct {
	Socket string `json:"socket_identity"`
	PID    int    `json:"peer_pid"`
	Birth  string `json:"peer_birth"`
}
type podmanAPI struct {
	provision *podmanServiceRoot
	attempt   []byte
	peer      podmanPeer
	identity  string
}

func serviceAttemptValid(b []byte, generation string) bool {
	parts := strings.Split(string(b), "\n")
	return len(parts) == 4 && parts[0] == "ANV-PODMAN-SERVICE-ATTEMPT-1" && parts[1] == generation && podmanTransaction("org.anv.run", parts[2]) && parts[3] == ""
}

func newPodmanAPI(ctx context.Context, name string) (*podmanAPI, error) {
	if ctx.Err() != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || !serviceNativeArchitecture() || !serviceTrustedParents("/usr/sbin/anv-helper-path") || !serviceTrustedParents("/usr/bin/anv-helper-path") {
		return nil, workRefused("controlled Podman API requires native rootful Linux operator")
	}
	p, e := loadPodmanProvision(name)
	if e != nil {
		return nil, workRefused("controlled Podman provision")
	}
	a := &podmanAPI{provision: p}
	a.attempt, e = p.read("service.active", 256)
	if e != nil || !serviceAttemptValid(a.attempt, p.profile.Generation) || !serviceLeaseActive(p) {
		a.close()
		return nil, workRefused("controlled Podman supervisor attempt unavailable")
	}
	conn, peer, e := dialPodmanPeer(ctx, p)
	if e != nil {
		a.close()
		return nil, workRefused("controlled Podman peer identity")
	}
	conn.Close()
	a.peer = peer
	profile, _ := json.Marshal(p.profile)
	bound, _ := json.Marshal(struct {
		Domain, Path, Provision, Attempt string
		Peer                             podmanPeer
	}{"ANV-PODMAN-API-SERVICE-2", p.path, serviceDigest(profile), serviceDigest(a.attempt), a.peer})
	a.identity = serviceDigest(bound)
	if a.current(ctx) != nil {
		a.close()
		return nil, Err
	}
	return a, nil
}
func (a *podmanAPI) close() { a.provision.root.Close() }
func (a *podmanAPI) current(ctx context.Context) error {
	if ctx.Err() != nil || a.provision.validate() != nil || !serviceLeaseActive(a.provision) {
		return Err
	}
	profile, e := a.provision.read("profile.json", 32768)
	want, _ := json.Marshal(a.provision.profile)
	if e != nil || !bytes.Equal(profile, want) {
		return Err
	}
	b, e := a.provision.read("service.active", 256)
	if e != nil || !bytes.Equal(b, a.attempt) || validatePodmanPeer(a.provision, a.peer) != nil {
		return Err
	}
	return nil
}
func (a *podmanAPI) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if a.current(ctx) != nil {
		return nil, Err
	}
	conn, peer, e := dialPodmanPeer(ctx, a.provision)
	if e != nil {
		return nil, Err
	}
	if peer != a.peer || a.current(ctx) != nil {
		conn.Close()
		return nil, Err
	}
	// The HTTP transport receives this same authenticated connected socket.
	return conn, nil
}

// Each request has a new authenticated connection, no proxy, no redirects,
// bounded headers/body and a deadline. It cannot open a TCP or ambient endpoint.
func (a *podmanAPI) readService(ctx context.Context, resource string) ([]byte, error) {
	return podmanServiceGET(ctx, resource, a.dial, a.current)
}
func (a *podmanAPI) readContainer(ctx context.Context, id string) ([]byte, error) {
	if !regexpContainerID(id) {
		return nil, Err
	}
	return podmanGET(ctx, "containers/"+id+"/json", a.dial, a.current)
}
func (a *podmanAPI) readVolume(ctx context.Context, name string) ([]byte, error) {
	if !kernelVolumeName(name) {
		return nil, Err
	}
	return podmanGET(ctx, "volumes/"+name+"/json", a.dial, a.current)
}
func podmanServiceGET(ctx context.Context, resource string, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) ([]byte, error) {
	if resource != "version" && resource != "info" {
		return nil, Err
	}
	return podmanGET(ctx, resource, dial, current)
}
func podmanGET(ctx context.Context, resource string, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) ([]byte, error) {
	if resource != "version" && resource != "info" && !(strings.HasPrefix(resource, "containers/") && strings.HasSuffix(resource, "/json") && regexpContainerID(strings.TrimSuffix(strings.TrimPrefix(resource, "containers/"), "/json"))) && !(strings.HasPrefix(resource, "volumes/") && strings.HasSuffix(resource, "/json") && kernelVolumeName(strings.TrimSuffix(strings.TrimPrefix(resource, "volumes/"), "/json"))) {
		return nil, podmanOperationFailure(Err, "service GET resource policy")
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: dial, Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: 3 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return Err }}
	req, e := http.NewRequestWithContext(child, http.MethodGet, "http://anv.invalid/v4.9.3/libpod/"+resource, nil)
	if e != nil {
		return nil, podmanOperationFailure(Err, "service GET request construction")
	}
	response, e := client.Do(req)
	if e != nil {
		return nil, podmanOperationFailure(Err, "service GET: "+podmanHTTPTransportStage(child, e))
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, podmanOperationFailure(Err, "service GET status policy")
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if e != nil {
		return nil, podmanOperationFailure(Err, "service GET body: "+podmanHTTPTransportStage(child, e))
	}
	if len(b) > 65536 {
		return nil, podmanOperationFailure(Err, "service GET body bound")
	}
	if current(child) != nil {
		return nil, podmanOperationFailure(Err, "service GET identity postgate")
	}
	if _, e := podmanJSON(b); e != nil {
		return nil, podmanOperationFailure(Err, "service GET JSON policy")
	}
	return b, nil
}
func podmanAPIReadiness(version, info []byte, p *podmanServiceRoot) error {
	v, e := podmanJSON(version)
	if e != nil {
		return Err
	}
	m := podmanObject(v)
	if !podmanFields(m, map[string]any{"Version": "4.9.3", "Os": "linux", "Arch": p.profile.Arch}) {
		return Err
	}
	components, ok := m["Components"].([]any)
	if !ok {
		return Err
	}
	found := 0
	for _, component := range components {
		c := podmanObject(component)
		if c["Name"] == "Podman Engine" {
			found++
			if !podmanFields(c, map[string]any{"Version": "4.9.3"}) || !podmanFields(podmanObject(c["Details"]), map[string]any{"APIVersion": "4.9.3", "Os": "linux", "Arch": p.profile.Arch}) {
				return Err
			}
		}
	}
	if found != 1 {
		return Err
	}
	// Podman CLI info sets serviceIsRemote locally. The raw API leaves it
	// false; transport authentication establishes which server answered here.
	return serviceHostReadiness(info, p, false)
}

// CheckPodmanService checks only controlled service identity and declarations.
// It takes no project/auth/key/image and does not admit a workspace or recovery.
func CheckPodmanService(ctx context.Context, name string) error {
	a, e := newPodmanAPI(ctx, name)
	if e != nil {
		return e
	}
	defer a.close()
	v, ve := a.readService(ctx, "version")
	i, ie := a.readService(ctx, "info")
	if ve != nil || ie != nil || podmanAPIReadiness(v, i, a.provision) != nil || a.current(ctx) != nil {
		return workRefused("authenticated controlled service declarations")
	}
	return nil
}
