package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func serviceSyntaxFixture() podmanProvision {
	v := podmanProvision{Version: 1, Kind: "ANV-PODMAN-ROOTFUL-SERVICE-1", Generation: strings.Repeat("a", 32), Root: "synthetic-root", Lease: "synthetic-lease", Arch: runtime.GOARCH, Tools: map[string]serviceTool{}, Roles: map[string]string{}, Files: map[string]string{}}
	for key, path := range map[string]string{"podman": "/usr/bin/podman", "runtime": "/usr/bin/crun", "conmon": "/usr/bin/conmon", "seccomp": "/usr/share/containers/seccomp.json"} {
		v.Tools[key] = serviceTool{Path: path, SHA256: strings.Repeat("b", 64), Identity: "synthetic-" + key}
	}
	for _, role := range serviceRoles {
		v.Roles[role] = "synthetic-" + role
	}
	for name := range serviceConfig("/tmp/private", nil) {
		v.Files[name] = strings.Repeat("c", 64)
	}
	return v
}

func TestPodmanServiceCanonicalProvisionRefusals(t *testing.T) {
	v := serviceSyntaxFixture()
	b, _ := json.Marshal(v)
	if got, e := decodePodmanProvision(b); e != nil || !reflect.DeepEqual(got, v) {
		t.Fatal("synthetic canonical parser control")
	}
	for _, fault := range []string{"duplicate", "unknown", "trailing", "oversize", "kind", "generation", "root", "lease", "architecture", "tool", "hash", "roles", "files"} {
		t.Run(fault, func(t *testing.T) {
			bad := append([]byte{}, b...)
			var m map[string]any
			json.Unmarshal(b, &m)
			switch fault {
			case "duplicate":
				bad = append([]byte(`{"version":1,`), b[1:]...)
			case "unknown":
				m["project_values"] = "synthetic-only"
				bad, _ = json.Marshal(m)
			case "trailing":
				bad = append(bad, []byte("{}")...)
			case "oversize":
				bad = bytes.Repeat([]byte("x"), 32769)
			case "kind":
				m["kind"] = "ANV-DOCKER-APPROVAL-1"
				bad, _ = json.Marshal(m)
			case "generation":
				m["generation"] = "../foreign"
				bad, _ = json.Marshal(m)
			case "root":
				m["root_identity"] = ""
				bad, _ = json.Marshal(m)
			case "lease":
				m["lease_identity"] = nil
				bad, _ = json.Marshal(m)
			case "architecture":
				m["architecture"] = "unknown"
				bad, _ = json.Marshal(m)
			case "tool":
				m["tools"].(map[string]any)["podman"].(map[string]any)["Path"] = "/owner/project/podman"
				bad, _ = json.Marshal(m)
			case "hash":
				m["tools"].(map[string]any)["runtime"].(map[string]any)["SHA256"] = ""
				bad, _ = json.Marshal(m)
			case "roles":
				delete(m["role_identities"].(map[string]any), "hooks")
				bad, _ = json.Marshal(m)
			case "files":
				m["file_sha256"].(map[string]any)["extra.conf"] = strings.Repeat("d", 64)
				bad, _ = json.Marshal(m)
			}
			if _, e := decodePodmanProvision(bad); e == nil {
				t.Fatal("unsafe or ambiguous provision accepted")
			}
		})
	}
}

func TestPodmanServiceCommandsExcludeAmbientConfiguration(t *testing.T) {
	t.Setenv("HOME", "/owner/private")
	t.Setenv("CONTAINERS_CONF", "/project/override.conf")
	t.Setenv("CONTAINER_HOST", "tcp://unrelated")
	t.Setenv("HTTP_PROXY", "http://unrelated")
	t.Setenv("SSH_AUTH_SOCK", "/owner/ssh-agent")
	p := &podmanServiceRoot{path: "/tmp/private", profile: serviceSyntaxFixture()}
	c := p.command(context.Background(), p.serverArgs()...)
	if c.Path != "/usr/bin/podman" || c.Dir != p.path || !reflect.DeepEqual(c.Env, p.environment()) {
		t.Fatal("client identity or cwd not pinned")
	}
	for _, arg := range append(c.Args, c.Env...) {
		if strings.Contains(arg, "/owner/") || strings.Contains(arg, "/project/") || strings.Contains(arg, "unrelated") {
			t.Fatal("ambient selection forwarded")
		}
	}
	for _, want := range []string{"--root=/tmp/private/graph", "--runroot=/tmp/private/run", "--storage-driver=vfs", "--cgroup-manager=cgroupfs", "--runtime=/usr/bin/crun", "--hooks-dir=/tmp/private/hooks", "--default-mounts-file=/tmp/private/mounts.conf", "--time=0", "unix:///tmp/private/service.sock"} {
		found := false
		for _, arg := range c.Args {
			found = found || arg == want
		}
		if !found {
			t.Fatal("missing controlled argument", want)
		}
	}
	for _, path := range []string{"", "relative", "/tmp/../foreign", "/tmp/space path", "/tmp/a%2fb", "/tmp/" + strings.Repeat("x", 110)} {
		if servicePath(path) {
			t.Fatal("unsupported or ambiguous socket path accepted")
		}
	}
}

func serviceReadinessFixture(p *podmanServiceRoot) ([]byte, []byte) {
	version := map[string]any{}
	for _, key := range []string{"Client", "Server"} {
		version[key] = map[string]any{"Version": "4.9.3", "APIVersion": "4.9.3", "Os": "linux", "OsArch": "linux/" + p.profile.Arch}
	}
	info := map[string]any{"host": map[string]any{"arch": p.profile.Arch, "os": "linux", "cgroupManager": "cgroupfs", "cgroupVersion": "v2", "serviceIsRemote": true, "ociRuntime": map[string]any{"path": "/usr/bin/crun"}, "conmon": map[string]any{"path": "/usr/bin/conmon"}, "security": map[string]any{"rootless": false, "seccompEnabled": true, "seccompProfilePath": p.path + "/seccomp.json"}}, "store": map[string]any{"configFile": p.path + "/storage.conf", "graphDriverName": "vfs", "graphRoot": p.path + "/graph", "runRoot": p.path + "/run", "volumePath": p.path + "/graph/volumes", "transientStore": false}}
	v, _ := json.Marshal(version)
	i, _ := json.Marshal(info)
	return v, i
}

func TestPodmanServiceReadinessRequiresIndependentProvision(t *testing.T) {
	p := &podmanServiceRoot{path: "/tmp/private", profile: serviceSyntaxFixture()}
	v, i := serviceReadinessFixture(p)
	if serviceReadiness(v, i, p) != nil {
		t.Fatal("synthetic readiness parser control")
	}
	for _, field := range []string{"host.arch", "host.cgroupManager", "host.cgroupVersion", "host.serviceIsRemote", "host.security.rootless", "host.security.seccompEnabled", "host.security.seccompProfilePath", "host.ociRuntime.path", "host.conmon.path", "store.configFile", "store.graphDriverName", "store.graphRoot", "store.runRoot", "store.volumePath", "store.transientStore"} {
		for _, fault := range []string{"missing", "null", "foreign"} {
			t.Run(field+"/"+fault, func(t *testing.T) {
				var m map[string]any
				json.Unmarshal(i, &m)
				parts := strings.Split(field, ".")
				for _, key := range parts[:len(parts)-1] {
					m = m[key].(map[string]any)
				}
				key := parts[len(parts)-1]
				switch fault {
				case "missing":
					delete(m, key)
				case "null":
					m[key] = nil
				case "foreign":
					m[key] = "foreign"
				}
				var all map[string]any
				json.Unmarshal(i, &all)
				target := all
				for _, key := range parts[:len(parts)-1] {
					target = target[key].(map[string]any)
				}
				if fault == "missing" {
					delete(target, key)
				} else {
					target[key] = m[key]
				}
				b, _ := json.Marshal(all)
				if serviceReadiness(v, b, p) == nil {
					t.Fatal("unsafe readiness accepted")
				}
			})
		}
	}
	for _, key := range []string{"Client", "Server"} {
		var version map[string]any
		json.Unmarshal(v, &version)
		version[key].(map[string]any)["Version"] = "9.0.0"
		bad, _ := json.Marshal(version)
		if serviceReadiness(bad, i, p) == nil {
			t.Fatal("unqualified version accepted")
		}
	}
	wrong := *p
	wrong.path = "/tmp/unrelated"
	if serviceReadiness(v, i, &wrong) == nil {
		t.Fatal("response-derived storage identity accepted")
	}
}

func TestPodmanServicePrivateRootWritesAndReplacement(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only service path primitive; native common private storage covered separately")
	}
	dir, e := os.MkdirTemp("", "anv-svc-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "p")
	alias := filepath.Join(dir, "alias")
	if os.Symlink(dir, alias) != nil {
		t.Fatal("synthetic alias")
	}
	if serviceInputPath(filepath.Join(alias, "new-profile")) {
		t.Fatal("init alias accepted although service would refuse it")
	}
	if securefs.MkdirPrivate(path) != nil {
		t.Fatal("private setup")
	}
	p, e := openServiceRoot(path)
	if e != nil {
		t.Fatal(e)
	}
	defer p.root.Close()
	if p.write("fixed", []byte("synthetic-only")) != nil || p.write("fixed", []byte("replacement")) == nil {
		t.Fatal("create-only private file")
	}
	if got, e := p.read("fixed", 100); e != nil || string(got) != "synthetic-only" {
		t.Fatal("retained private read")
	}
	p.profile.Generation = strings.Repeat("a", 32)
	attempt, e := p.beginAttempt()
	if e != nil {
		t.Fatal("attempt durability")
	}
	if p.finishAttempt(attempt, false) == nil || p.startAvailable() == nil {
		t.Fatal("unreaped synthetic child allowed another start")
	}
	if _, e := p.read("service.active", 256); e != nil {
		t.Fatal("unresolved attempt lost")
	}
	if p.finishAttempt(attempt, true) != nil || p.startAvailable() != nil {
		t.Fatal("known-reaped attempt did not release restart block")
	}
	if os.Rename(path, path+"-retained") != nil {
		t.Fatal("synthetic root rename")
	}
	if securefs.MkdirPrivate(path) != nil {
		t.Fatal("replacement root")
	}
	if p.current() || p.write("unexpected", []byte("x")) == nil {
		t.Fatal("named root replacement not refused")
	}
	if b, e := os.ReadFile(filepath.Join(path+"-retained", "fixed")); e != nil || string(b) != "synthetic-only" {
		t.Fatal("original retained data changed")
	}
}

func TestPodmanServiceUnsupportedOwnerRefusesBeforeSetup(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("rootful service needs actual dedicated acceptance fixture")
	}
	path := filepath.Join(t.TempDir(), "must-not-create")
	var out bytes.Buffer
	if InitPodmanService(context.Background(), path) == nil || ServePodman(context.Background(), path, &out) == nil {
		t.Fatal("unsupported service owner admitted")
	}
	if _, e := os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("unsupported setup changed filesystem")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if InitPodmanService(ctx, path) == nil || ServePodman(ctx, path, &out) == nil {
		t.Fatal("cancelled setup admitted")
	}
}

func TestPodmanServiceFreshOwnedSocketHardening(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux socket primitive")
	}
	dir, e := os.MkdirTemp("", "anv-svc-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "p")
	if securefs.MkdirPrivate(path) != nil {
		t.Fatal("private profile")
	}
	p, e := openServiceRoot(path)
	if e != nil {
		t.Fatal(e)
	}
	defer p.root.Close()
	name := filepath.Join(path, "service.sock")
	l, e := net.Listen("unix", name)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if os.Chmod(name, 0755) != nil || !serviceSocketOwned(name) {
		t.Fatal("fresh owned socket permission bootstrap")
	}
	if p.startAvailable() == nil {
		t.Fatal("owned preexisting socket was adopted")
	}
	if p.root.Chmod("service.sock", 0600) != nil {
		t.Fatal("socket restriction")
	}
	fi, e := p.root.Lstat("service.sock")
	if e != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("socket not owner-only")
	}
}

func TestPodmanServiceExactHomeAndHooksContents(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux private service roles")
	}
	dir, e := os.MkdirTemp("", "anv-svc-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "p")
	if securefs.MkdirPrivate(path) != nil {
		t.Fatal("profile")
	}
	p, e := openServiceRoot(path)
	if e != nil {
		t.Fatal(e)
	}
	defer p.root.Close()
	for _, role := range []string{"home", "hooks"} {
		if securefs.MkdirPrivate(filepath.Join(path, role)) != nil {
			t.Fatal(role)
		}
	}
	if p.roleContents("home") == nil {
		t.Fatal("missing pinned home configuration accepted")
	}
	if p.write("home/.rpmmacros", []byte("%_dbpath /synthetic/cache\n")) != nil {
		t.Fatal("pinned config")
	}
	if p.roleContents("home") != nil || p.roleContents("hooks") != nil {
		t.Fatal("valid bounded directory read refused")
	}
	if p.write("home/extra", []byte("synthetic")) != nil || p.roleContents("home") == nil {
		t.Fatal("unexpected home config accepted")
	}
	if p.write("hooks/extra", []byte("synthetic")) != nil || p.roleContents("hooks") == nil {
		t.Fatal("hook input accepted")
	}
}
