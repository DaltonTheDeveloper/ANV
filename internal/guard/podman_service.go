package guard

// Controlled service provisioning is separate from runtime admission. These
// commands accept no project, snapshot, key, agent auth or arbitrary program.
import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const podmanServicePATH = "/usr/sbin:/usr/bin"
const serviceToolByteLimit = 128 << 20

var serviceRoles = []string{"home", "hooks", "engine-run", "graph", "run", "libpod-tmp", "rpmdb"}

type serviceTool struct {
	Path, SHA256, Identity string
}
type podmanProvision struct {
	Version    int                    `json:"version"`
	Kind       string                 `json:"kind"`
	Generation string                 `json:"generation"`
	Root       string                 `json:"root_identity"`
	Lease      string                 `json:"lease_identity"`
	Arch       string                 `json:"architecture"`
	Tools      map[string]serviceTool `json:"tools"`
	Roles      map[string]string      `json:"role_identities"`
	Files      map[string]string      `json:"file_sha256"`
}
type podmanServiceRoot struct {
	root     *os.Root
	path, id string
	profile  podmanProvision
}

func servicePath(name string) bool {
	// Short, unambiguous native Unix endpoints only in this first provisioner.
	// Desktop transports/long or escaped socket paths are not implicitly admitted.
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || len(name+"/service.sock") > 100 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_-.", c)) {
			return false
		}
	}
	return true
}
func serviceInputPath(name string) bool {
	if !servicePath(name) || !serviceProfileNamespace(name) {
		return false
	}
	parent, e := securefs.CanonicalDirectory(filepath.Dir(name))
	return e == nil && parent == filepath.Dir(name)
}

func openServiceRoot(name string) (*podmanServiceRoot, error) {
	if name == "" {
		return nil, Err
	}
	if !serviceInputPath(name) {
		return nil, Err
	}
	a, e := filepath.Abs(name)
	if e != nil || !servicePath(a) || !serviceProfileNamespace(a) {
		return nil, Err
	}
	fi, e := os.Lstat(a)
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, Err
	}
	r, e := os.OpenRoot(a)
	if e != nil {
		return nil, Err
	}
	id, e := securefs.RootIdentity(r)
	if e != nil || !securefs.PrivateRoot(r) {
		r.Close()
		return nil, Err
	}
	return &podmanServiceRoot{root: r, path: a, id: id}, nil
}
func (p *podmanServiceRoot) current() bool {
	r, e := openServiceRoot(p.path)
	if e != nil {
		return false
	}
	defer r.root.Close()
	return r.id == p.id && securefs.PrivateRoot(p.root)
}
func (p *podmanServiceRoot) read(name string, limit int64) ([]byte, error) {
	if !p.current() {
		return nil, Err
	}
	f, e := securefs.OpenRootFile(p.root, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	if !securefs.Private(f, false) {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit || !p.current() {
		return nil, Err
	}
	return b, nil
}
func (p *podmanServiceRoot) write(name string, data []byte) error {
	if !p.current() {
		return Err
	}
	f, e := securefs.OpenRootFile(p.root, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return Err
	}
	_, e = f.Write(data)
	if e == nil && securefs.Private(f, false) {
		e = f.Sync()
	} else {
		e = Err
	}
	ce := f.Close()
	if e != nil || ce != nil || securefs.SyncDirectory(p.root) != nil || !p.current() {
		return Err
	}
	return nil
}
func serviceDigest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Shared trust/open/metadata predicates for provisioning and fresh validation.
// Callers own the returned handle; no fingerprint or successful check is cached.
func openServiceTool(path string, executable bool) (*os.File, string, error) {
	if !serviceTrustedParents(path) {
		return nil, "", Err
	}
	f, e := securefs.OpenFile(path, os.O_RDONLY, 0)
	if e != nil {
		return nil, "", Err
	}
	fi, e := f.Stat()
	if e != nil || !securefs.TrustedExecutable(fi) || executable && fi.Mode().Perm()&0111 == 0 || fi.Size() > serviceToolByteLimit {
		f.Close()
		return nil, "", Err
	}
	id, e := securefs.Identity(f)
	if e != nil {
		f.Close()
		return nil, "", Err
	}
	return f, id, nil
}

func serviceToolFingerprint(path string, executable bool) (serviceTool, []byte, error) {
	f, id, e := openServiceTool(path, executable)
	if e != nil {
		return serviceTool{}, nil, Err
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, serviceToolByteLimit+1))
	if e != nil || len(b) > serviceToolByteLimit {
		return serviceTool{}, nil, Err
	}
	return serviceTool{Path: path, SHA256: serviceDigest(b), Identity: id}, b, nil
}

// Read to EOF or max+1 exactly as the full-byte path does. Never trust stat size
// as a read boundary: a file can grow after stat. Read errors have no digest.
func streamServiceToolDigest(source io.Reader) (string, error) {
	h := sha256.New()
	var buffer [64 << 10]byte
	n, e := io.CopyBuffer(h, io.LimitReader(source, serviceToolByteLimit+1), buffer[:])
	if e != nil || n > serviceToolByteLimit {
		return "", Err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func currentServiceToolFingerprint(path string, executable bool) (serviceTool, error) {
	f, id, e := openServiceTool(path, executable)
	if e != nil {
		return serviceTool{}, Err
	}
	defer f.Close()
	digest, e := streamServiceToolDigest(f)
	if e != nil {
		return serviceTool{}, Err
	}
	return serviceTool{Path: path, SHA256: digest, Identity: id}, nil
}

func serviceConfig(path string, seccomp []byte) map[string][]byte {
	q := strconv.Quote
	return map[string][]byte{
		"containers.conf": []byte("[containers]\nenv = []\nenv_host = false\nhttp_proxy = false\nmounts = []\ndefault_sysctls = []\nseccomp_profile = " + q(path+"/seccomp.json") + "\n[engine]\ncgroup_manager = \"cgroupfs\"\nevents_logger = \"file\"\nhooks_dir = [" + q(path+"/hooks") + "]\nconmon_path = [\"/usr/bin/conmon\"]\n"),
		"storage.conf":    []byte("[storage]\ndriver = \"vfs\"\nrunroot = " + q(path+"/run") + "\ngraphroot = " + q(path+"/graph") + "\n[storage.options]\nadditionalimagestores = []\n"),
		"registries.conf": []byte("unqualified-search-registries = []\n"),
		"mounts.conf":     {},
		"auth.json":       []byte("{\"auths\":{}}\n"),
		"seccomp.json":    seccomp,
		"home/.rpmmacros": []byte("%_dbpath " + path + "/rpmdb/data\n"),
	}
}
func (p *podmanServiceRoot) environment() []string {
	return []string{"PATH=" + podmanServicePATH, "HOME=" + p.path + "/home", "XDG_RUNTIME_DIR=" + p.path + "/engine-run", "CONTAINERS_CONF=" + p.path + "/containers.conf", "CONTAINERS_STORAGE_CONF=" + p.path + "/storage.conf", "CONTAINERS_REGISTRIES_CONF=" + p.path + "/registries.conf", "REGISTRY_AUTH_FILE=" + p.path + "/auth.json"}
}
func (p *podmanServiceRoot) serverArgs() []string {
	return []string{"--root=" + p.path + "/graph", "--runroot=" + p.path + "/run", "--tmpdir=" + p.path + "/libpod-tmp", "--storage-driver=vfs", "--cgroup-manager=cgroupfs", "--events-backend=file", "--runtime=" + p.profile.Tools["runtime"].Path, "--hooks-dir=" + p.path + "/hooks", "--default-mounts-file=" + p.path + "/mounts.conf", "system", "service", "--time=0", "unix://" + p.path + "/service.sock"}
}
func (p *podmanServiceRoot) command(ctx context.Context, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, p.profile.Tools["podman"].Path, args...)
	c.Dir, c.Env = p.path, p.environment()
	return c
}

// This initial provisioner deliberately requires an explicit rootful Linux
// operator. It never invokes sudo, adopts another engine or takes project input.
func InitPodmanService(ctx context.Context, name string) error {
	if ctx.Err() != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || !serviceNativeArchitecture() || name == "" {
		return workRefused("controlled service requires native rootful Linux operator")
	}
	if !serviceTrustedParents("/usr/sbin/anv-helper-path") || !serviceTrustedParents("/usr/bin/anv-helper-path") {
		return workRefused("trusted service helper namespace")
	}
	path, e := securefs.NewPath(name)
	if e != nil || !serviceInputPath(name) || path != name {
		return workRefused("new short private service path required")
	}
	tools := map[string]serviceTool{}
	var seccomp []byte
	for _, item := range []struct{ key, path string }{{"podman", "/usr/bin/podman"}, {"conmon", "/usr/bin/conmon"}, {"seccomp", "/usr/share/containers/seccomp.json"}} {
		tool, data, e := serviceToolFingerprint(item.path, item.key != "seccomp")
		if e != nil {
			return workRefused("trusted service dependency unavailable: " + item.key)
		}
		tools[item.key] = tool
		if item.key == "seccomp" {
			if len(data) > 2<<20 || !json.Valid(data) {
				return Err
			}
			seccomp = data
		}
	}
	for _, executable := range []string{"/usr/bin/crun", "/usr/bin/runc"} {
		tool, _, e := serviceToolFingerprint(executable, true)
		if e == nil {
			tools["runtime"] = tool
			break
		}
	}
	if tools["runtime"].Path == "" {
		return workRefused("trusted OCI runtime unavailable")
	}
	return createPodmanProvision(ctx, path, tools, seccomp)
}

func createPodmanProvision(ctx context.Context, path string, tools map[string]serviceTool, seccomp []byte) error {
	if securefs.MkdirPrivate(path) != nil {
		return Err
	}
	p, e := openServiceRoot(path)
	if e != nil {
		return e
	}
	defer p.root.Close()
	var token [16]byte
	if _, e = rand.Read(token[:]); e != nil {
		return Err
	}
	p.profile = podmanProvision{Version: 1, Kind: "ANV-PODMAN-ROOTFUL-SERVICE-1", Generation: hex.EncodeToString(token[:]), Root: p.id, Arch: runtime.GOARCH, Tools: tools, Roles: map[string]string{}, Files: map[string]string{}}
	for _, role := range serviceRoles {
		if !p.current() || securefs.MkdirPrivate(filepath.Join(path, role)) != nil {
			return Err
		}
		r, e := p.root.OpenRoot(role)
		if e != nil {
			return Err
		}
		id, e := securefs.RootIdentity(r)
		r.Close()
		if e != nil {
			return Err
		}
		p.profile.Roles[role] = id
	}
	for name, data := range serviceConfig(path, seccomp) {
		if p.write(name, data) != nil {
			return Err
		}
		p.profile.Files[name] = serviceDigest(data)
	}
	if p.write("service.lease", nil) != nil {
		return Err
	}
	f, e := securefs.OpenRootFile(p.root, "service.lease", os.O_RDONLY, 0)
	if e != nil {
		return Err
	}
	p.profile.Lease, e = securefs.Identity(f)
	f.Close()
	if e != nil {
		return Err
	}
	// Version is checked only after all environment/config paths are controlled.
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, e := serviceOutput(p.command(vctx, "--version"))
	if e != nil || strings.TrimSpace(string(b)) != "podman version 4.9.3" {
		return workRefused("only observed Podman4.9.3 service schema supported")
	}
	data, _ := json.Marshal(p.profile)
	if ctx.Err() != nil {
		return Err
	}
	return p.write("profile.json", data)
}

func decodePodmanProvision(b []byte) (podmanProvision, error) {
	var v podmanProvision
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if len(b) > 32768 || d.Decode(&v) != nil {
		return v, Err
	}
	canonical, _ := json.Marshal(v)
	if !bytes.Equal(canonical, b) || v.Version != 1 || v.Kind != "ANV-PODMAN-ROOTFUL-SERVICE-1" || !podmanTransaction("org.anv.run", v.Generation) || v.Arch != runtime.GOARCH || v.Root == "" || v.Lease == "" || len(v.Tools) != 4 || len(v.Roles) != len(serviceRoles) {
		return v, Err
	}
	allowed := map[string][]string{"podman": {"/usr/bin/podman"}, "conmon": {"/usr/bin/conmon"}, "runtime": {"/usr/bin/crun", "/usr/bin/runc"}, "seccomp": {"/usr/share/containers/seccomp.json"}}
	for key, paths := range allowed {
		t := v.Tools[key]
		found := false
		for _, path := range paths {
			found = found || t.Path == path
		}
		if !found || !regexpContainerID(t.SHA256) || t.Identity == "" {
			return v, Err
		}
	}
	for _, role := range serviceRoles {
		if v.Roles[role] == "" {
			return v, Err
		}
	}
	files := serviceConfig("/fixed-profile", nil)
	if len(files) != len(v.Files) {
		return v, Err
	}
	for name := range files {
		if !regexpContainerID(v.Files[name]) {
			return v, Err
		}
	}
	return v, nil
}

func loadPodmanProvision(name string) (*podmanServiceRoot, error) {
	p, e := openServiceRoot(name)
	if e != nil {
		return nil, e
	}
	b, e := p.read("profile.json", 32768)
	if e != nil {
		p.root.Close()
		return nil, Err
	}
	p.profile, e = decodePodmanProvision(b)
	if e != nil || p.validate() != nil {
		p.root.Close()
		return nil, Err
	}
	return p, nil
}
func (p *podmanServiceRoot) validate() error {
	v := p.profile
	if !p.current() || v.Version != 1 || v.Kind != "ANV-PODMAN-ROOTFUL-SERVICE-1" || v.Root != p.id || !podmanTransaction("org.anv.run", v.Generation) || v.Arch != runtime.GOARCH || len(v.Tools) != 4 || len(v.Roles) != len(serviceRoles) {
		return Err
	}
	for _, key := range []string{"podman", "conmon", "runtime", "seccomp"} {
		t := v.Tools[key]
		allowed := map[string][]string{"podman": {"/usr/bin/podman"}, "conmon": {"/usr/bin/conmon"}, "runtime": {"/usr/bin/crun", "/usr/bin/runc"}, "seccomp": {"/usr/share/containers/seccomp.json"}}
		found := false
		for _, name := range allowed[key] {
			found = found || name == t.Path
		}
		if !found {
			return Err
		}
		actual, e := currentServiceToolFingerprint(t.Path, key != "seccomp")
		if e != nil || actual != t {
			return workRefused("service dependency changed: " + key)
		}
	}
	seccomp, e := p.read("seccomp.json", 2<<20)
	if e != nil || serviceDigest(seccomp) != v.Tools["seccomp"].SHA256 {
		return workRefused("service seccomp copy changed")
	}
	expected := serviceConfig(p.path, seccomp)
	if len(v.Files) != len(expected) {
		return Err
	}
	for name, want := range expected {
		actual, e := p.read(name, 2<<20)
		if e != nil || !bytes.Equal(want, actual) || v.Files[name] != serviceDigest(want) {
			return workRefused("service config changed: " + name)
		}
	}
	for _, role := range serviceRoles {
		fi, e := p.root.Lstat(role)
		if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return workRefused("service role path changed: " + role)
		}
		r, e := p.root.OpenRoot(role)
		if e != nil {
			return Err
		}
		id, e := securefs.RootIdentity(r)
		private := securefs.PrivateRoot(r)
		r.Close()
		if e != nil || id != v.Roles[role] {
			return workRefused("service role identity changed: " + role)
		}
		if !private {
			return workRefused("service role no longer private: " + role)
		}
		if role == "hooks" || role == "home" {
			if p.roleContents(role) != nil {
				return workRefused("unexpected service configuration in " + role)
			}
		}
	}
	return nil
}

func (p *podmanServiceRoot) roleContents(role string) error {
	f, e := p.root.Open(role)
	if e != nil {
		return Err
	}
	defer f.Close()
	entries, e := f.ReadDir(2)
	if role == "hooks" && len(entries) == 0 && e == io.EOF {
		return nil
	}
	if role == "home" && len(entries) == 1 && entries[0].Name() == ".rpmmacros" && entries[0].Type().IsRegular() && (e == nil || e == io.EOF) {
		return nil
	}
	return Err
}

func serviceOutput(c *exec.Cmd) ([]byte, error) {
	var b bytes.Buffer
	c.WaitDelay = 2 * time.Second
	c.Stdout = &limitedServiceOutput{out: &b}
	if c.Run() != nil {
		return nil, Err
	}
	return b.Bytes(), nil
}

type limitedServiceOutput struct{ out *bytes.Buffer }

func (w *limitedServiceOutput) Write(b []byte) (int, error) {
	if len(b) > 65536-w.out.Len() {
		return 0, Err
	}
	return w.out.Write(b)
}

func serviceReadiness(version, info []byte, p *podmanServiceRoot) error {
	v, e := podmanJSON(version)
	if e != nil {
		return Err
	}
	versionMap := podmanObject(v)
	for _, key := range []string{"Client", "Server"} {
		if !podmanFields(podmanObject(versionMap[key]), map[string]any{"Version": "4.9.3", "APIVersion": "4.9.3", "Os": "linux", "OsArch": "linux/" + p.profile.Arch}) {
			return workRefused("controlled service version/native schema")
		}
	}
	return serviceHostReadiness(info, p, true)
}

func serviceHostReadiness(info []byte, p *podmanServiceRoot, clientRemote bool) error {
	v, e := podmanJSON(info)
	if e != nil {
		return Err
	}
	actual := podmanObject(v)
	host := podmanObject(actual["host"])
	if !podmanFields(host, map[string]any{"arch": p.profile.Arch, "os": "linux", "cgroupManager": "cgroupfs", "cgroupVersion": "v2", "serviceIsRemote": clientRemote}) || !podmanFields(podmanObject(host["ociRuntime"]), map[string]any{"path": p.profile.Tools["runtime"].Path}) || !podmanFields(podmanObject(host["conmon"]), map[string]any{"path": p.profile.Tools["conmon"].Path}) || !podmanFields(podmanObject(host["security"]), map[string]any{"rootless": false, "seccompEnabled": true, "seccompProfilePath": p.path + "/seccomp.json"}) {
		return workRefused("controlled service host/security declaration")
	}
	if !podmanFields(podmanObject(actual["store"]), map[string]any{"configFile": p.path + "/storage.conf", "graphDriverName": "vfs", "graphRoot": p.path + "/graph", "runRoot": p.path + "/run", "volumePath": p.path + "/graph/volumes", "transientStore": false}) {
		return workRefused("controlled service store declaration")
	}
	return nil
}

func (p *podmanServiceRoot) startAvailable() error {
	if !p.current() {
		return Err
	}
	for _, name := range []string{"service.active", "service.sock"} {
		if _, e := p.root.Lstat(name); !os.IsNotExist(e) {
			return Err
		}
	}
	return nil
}
func (p *podmanServiceRoot) beginAttempt() ([]byte, error) {
	if p.startAvailable() != nil {
		return nil, Err
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, Err
	}
	b := []byte("ANV-PODMAN-SERVICE-ATTEMPT-1\n" + p.profile.Generation + "\n" + hex.EncodeToString(nonce[:]) + "\n")
	if p.write("service.active", b) != nil {
		return nil, Err
	}
	return b, nil
}
func (p *podmanServiceRoot) finishAttempt(b []byte, reaped bool) error {
	if !reaped {
		return Err
	}
	actual, e := p.read("service.active", 256)
	if e != nil || !bytes.Equal(actual, b) || p.root.Remove("service.active") != nil || securefs.SyncDirectory(p.root) != nil || !p.current() {
		return Err
	}
	return nil
}

// ServePodman keeps a foreground supervisor and OS lease. Parent-death SIGTERM
// is only a request to its direct child, not guaranteed child/container cleanup.
// Every preexisting endpoint refuses; no stale-socket deletion or adoption exists.
func ServePodman(ctx context.Context, name string, out io.Writer) error {
	if ctx.Err() != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || !serviceNativeArchitecture() {
		return workRefused("controlled service requires native rootful Linux operator")
	}
	if !serviceTrustedParents("/usr/sbin/anv-helper-path") || !serviceTrustedParents("/usr/bin/anv-helper-path") {
		return workRefused("trusted service helper namespace")
	}
	p, e := loadPodmanProvision(name)
	if e != nil {
		return workRefused("controlled service provision")
	}
	defer p.root.Close()
	lease, e := securefs.OpenRootFile(p.root, "service.lease", os.O_RDONLY, 0)
	if e != nil {
		return Err
	}
	defer lease.Close()
	id, e := securefs.Identity(lease)
	if e != nil || id != p.profile.Lease || !securefs.Private(lease, false) || journalLock(lease) != nil {
		return workRefused("controlled service already active or changed")
	}
	if p.startAvailable() != nil {
		return workRefused("prior service attempt or endpoint requires exact owner reconciliation")
	}
	if ctx.Err() != nil {
		return Err
	}
	attempt, e := p.beginAttempt()
	if e != nil {
		return workRefused("controlled service attempt durability")
	}
	child := exec.Command(p.profile.Tools["podman"].Path, p.serverArgs()...)
	child.Dir, child.Env = p.path, p.environment()
	unlock, e := startControlledService(child)
	if e != nil {
		return workRefused("controlled service start")
	}
	defer unlock()
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			child.Process.Signal(os.Interrupt)
			select {
			case <-done:
				reaped = true
			case <-time.After(5 * time.Second):
				child.Process.Kill()
				select {
				case <-done:
					reaped = true
				case <-time.After(5 * time.Second):
					// Identity/profile are retained; endpoint is never deleted.
				}
			}
		}
		// Unknown termination retains a durable restart block even after this
		// bounded supervisor releases its OS lease. Never infer absence from it.
		p.finishAttempt(attempt, reaped)
	}()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return Err
		case <-done:
			reaped = true
			return workRefused("controlled service exited before readiness")
		case <-deadline.C:
			return workRefused("controlled service readiness unavailable")
		case <-ticker.C:
			rpc, cancel := context.WithTimeout(ctx, 2*time.Second)
			args := []string{"--remote", "--url=unix://" + p.path + "/service.sock"}
			v, ve := serviceOutput(p.command(rpc, append(append([]string{}, args...), "version", "--format=json")...))
			info, ie := serviceOutput(p.command(rpc, append(append([]string{}, args...), "info", "--format=json")...))
			cancel()
			if ve != nil || ie != nil {
				continue
			}
			if e := serviceReadiness(v, info, p); e != nil {
				return e
			}
			if e := p.validate(); e != nil {
				return e
			}
			if !serviceSocketOwned(filepath.Join(p.path, "service.sock")) {
				return workRefused("controlled service endpoint ownership")
			}
			if p.root.Chmod("service.sock", 0600) != nil {
				return workRefused("controlled service endpoint hardening")
			}
			socket, socketErr := p.root.Lstat("service.sock")
			if socketErr != nil || socket.Mode().Perm()&0077 != 0 || !p.current() {
				return workRefused("controlled service endpoint permissions")
			}
			select {
			case <-done:
				reaped = true
				return Err
			default:
			}
			if _, e = fmt.Fprintf(out, "controlled rootful Podman service ready; supervisor PID %d; service PID %d; full workspace qualification incomplete\n", os.Getpid(), child.Process.Pid); e != nil {
				return Err
			}
			select {
			case <-ctx.Done():
				return Err
			case <-done:
				reaped = true
				return workRefused("controlled service exited")
			}
		}
	}
}
