package guard

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// These are actual native Podman captures, not synthetic Docker-shaped mocks.
func podmanCapture(t *testing.T, file string) map[string]json.RawMessage {
	t.Helper()
	b, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(b, &envelope) != nil {
		t.Fatal("invalid capture")
	}
	if observed, present := envelope["observed"]; present {
		if json.Unmarshal(observed, &envelope) != nil {
			t.Fatal("invalid observed capture")
		}
	}
	var version struct{ Server struct{ Version string } }
	if json.Unmarshal(envelope["version"], &version) != nil || version.Server.Version != "4.9.3" {
		t.Fatal("unqualified Podman schema version")
	}
	return envelope
}

func podmanExpected(t *testing.T, capture map[string]json.RawMessage, key string) (podmanProfile, []byte) {
	t.Helper()
	var c struct {
		ID         string `json:"Id"`
		Image      string
		OCIRuntime string
		Config     struct{ Labels map[string]string }
		Mounts     []struct{ Name, Source string }
	}
	if json.Unmarshal(capture[key], &c) != nil {
		t.Fatal("invalid container capture")
	}
	p := podmanProfile{container: c.ID, image: c.Image, transaction: c.Config.Labels["org.anv.discovery"], label: "org.anv.discovery", ociRuntime: c.OCIRuntime}
	if key != "guard_inspect" {
		if len(c.Mounts) != 1 {
			t.Fatal("missing actual memory mount")
		}
		p.volume, p.mountpoint = c.Mounts[0].Name, c.Mounts[0].Source
		p.readOnlyVolume = key == "reader_inspect"
	}
	// Fresh live discovery uses separately recorded create IDs, transaction,
	// selected image/runtime and the configured server storage root. Historical
	// captures predate that input and only attest parser regression coverage.
	if expected, present := capture["profile_expectations"]; present {
		var v struct {
			Label, Transaction, Image, Runtime, Volume, Mountpoint string
			Containers                                             map[string]string
		}
		if json.Unmarshal(expected, &v) != nil {
			t.Fatal("invalid independent profile expectations")
		}
		p.container, p.image, p.label, p.transaction, p.ociRuntime = v.Containers[key], v.Image, v.Label, v.Transaction, v.Runtime
		if key != "guard_inspect" {
			p.volume, p.mountpoint = v.Volume, v.Mountpoint
		}
	}
	b := append([]byte{'['}, capture[key]...)
	b = append(b, ']')
	return p, b
}

func verifyPodmanCapture(t *testing.T, file string, requireExpected bool) {
	t.Helper()
	capture := podmanCapture(t, file)
	if _, present := capture["profile_expectations"]; requireExpected && !present {
		t.Fatal("live acceptance requires independently recorded profile expectations")
	}
	for _, key := range []string{"guard_inspect", "writer_inspect", "reader_inspect"} {
		p, raw := podmanExpected(t, capture, key)
		if validatePodmanInspection(raw, p) != nil {
			t.Fatal("actual Podman profile refused:", key)
		}
		if p.volume != "" && validatePodmanVolume(capture["volume_inspect"], p.volume, p.label, p.transaction, p.mountpoint) != nil {
			t.Fatal("actual Podman memory volume refused")
		}
	}
}

func TestPodmanNativeCapturedProfiles(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			verifyPodmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-"+arch+"-discovery.json"), false)
		})
	}
}

// The actual discovery harness supplies a fresh capture from this job's real
// service. Ordinary unit runs skip this acceptance rather than claim runtime proof.
func TestPodmanDiscoveryProfile(t *testing.T) {
	file := os.Getenv("ANV_PODMAN_DISCOVERY_CAPTURE")
	if file == "" {
		t.Skip("actual Podman discovery capture required")
	}
	verifyPodmanCapture(t, file, true)
}

func TestPodmanLiveCaptureRequiresExpectedIdentity(t *testing.T) {
	capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-amd64-discovery.json"))
	delete(capture, "profile_expectations")
	raw, e := json.Marshal(capture)
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(t.TempDir(), "missing-expected.json")
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(executable, "-test.run=^TestPodmanDiscoveryProfile$", "-test.count=1")
	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, "ANV_PODMAN_DISCOVERY_CAPTURE=") {
			c.Env = append(c.Env, env)
		}
	}
	c.Env = append(c.Env, "ANV_PODMAN_DISCOVERY_CAPTURE="+file)
	out, e := c.CombinedOutput()
	if e == nil || !strings.Contains(string(out), "live acceptance requires independently recorded profile expectations") {
		t.Fatal("live fixture without independent identity expectations did not refuse")
	}
}

func TestPodmanProfileRefusesMetadataFaults(t *testing.T) {
	capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-amd64-discovery.json"))
	p, raw := podmanExpected(t, capture, "writer_inspect")
	// Each case alters a real response. Absence/null must not silently become a
	// safe zero value, and wrong types must not be coerced by JSON parsing.
	fields := []string{
		"Id", "Image", "Pod", "IsInfra", "IsService", "OCIRuntime", "EffectiveCaps", "BoundingCaps", "Dependencies",
		"State.Status", "State.Running", "State.Paused", "State.Restarting", "State.Pid",
		"Config.User", "Config.WorkingDir", "Config.Hostname", "Config.Domainname", "Config.Tty", "Config.Volumes", "Config.Env", "Config.Labels.org.anv.discovery",
		"HostConfig.Privileged", "HostConfig.PublishAllPorts", "HostConfig.ReadonlyRootfs", "HostConfig.NetworkMode", "HostConfig.PidMode", "HostConfig.UTSMode", "HostConfig.IpcMode", "HostConfig.CgroupMode", "HostConfig.CgroupManager", "HostConfig.UsernsMode",
		"HostConfig.Memory", "HostConfig.NanoCpus", "HostConfig.CpuPeriod", "HostConfig.CpuQuota", "HostConfig.PidsLimit", "HostConfig.OomKillDisable", "HostConfig.AutoRemove", "HostConfig.ContainerIDFile", "HostConfig.VolumesFrom", "HostConfig.Links", "HostConfig.Tmpfs", "HostConfig.PortBindings", "HostConfig.Devices", "HostConfig.CapAdd", "HostConfig.CapDrop", "HostConfig.GroupAdd", "HostConfig.Dns", "HostConfig.DnsOptions", "HostConfig.DnsSearch", "HostConfig.ExtraHosts", "HostConfig.CgroupConf", "HostConfig.RestartPolicy.Name", "HostConfig.RestartPolicy.MaximumRetryCount", "HostConfig.LogConfig.Type", "HostConfig.SecurityOpt", "HostConfig.Binds", "Mounts",
	}
	for _, field := range fields {
		for _, fault := range []string{"missing", "wrong-type", "null"} {
			t.Run(field+"/"+fault, func(t *testing.T) {
				var values []map[string]any
				if json.Unmarshal(raw, &values) != nil {
					t.Fatal("invalid fixture")
				}
				m := values[0]
				parts := strings.Split(field, ".")
				// Label names contain literal dots, unlike object path separators.
				if field == "Config.Labels.org.anv.discovery" {
					parts = []string{"Config", "Labels", "org.anv.discovery"}
				}
				for _, key := range parts[:len(parts)-1] {
					m = m[key].(map[string]any)
				}
				key := parts[len(parts)-1]
				wasNull := m[key] == nil
				switch fault {
				case "missing":
					delete(m, key)
				case "wrong-type":
					m[key] = map[string]any{"not": "the field type"}
				case "null":
					if wasNull {
						return // Required nulls are tested by missing/wrong-type.
					}
					m[key] = nil
				}
				changed, _ := json.Marshal(values)
				if validatePodmanInspection(changed, p) == nil {
					t.Fatal("unsafe altered inspect accepted")
				}
			})
		}
	}
	for _, change := range []func(*podmanProfile){
		func(p *podmanProfile) { p.container = strings.Repeat("f", 64) },
		func(p *podmanProfile) { p.image = strings.Repeat("f", 64) },
		func(p *podmanProfile) { p.transaction = strings.Repeat("f", 32) },
		func(p *podmanProfile) { p.ociRuntime = "/untrusted/runtime" },
		func(p *podmanProfile) { p.mountpoint = "/owner/source" },
		func(p *podmanProfile) { p.volume = "owner-volume" },
		func(p *podmanProfile) { p.readOnlyVolume = true },
	} {
		changed := p
		change(&changed)
		if validatePodmanInspection(raw, changed) == nil {
			t.Fatal("wrong expected identity or mount accepted")
		}
	}
	for _, unsafe := range []struct {
		section, field string
		value          any
	}{
		{"HostConfig", "Privileged", true}, {"HostConfig", "ReadonlyRootfs", false},
		{"HostConfig", "PidMode", "host"}, {"HostConfig", "NetworkMode", "host"},
		{"HostConfig", "Memory", 0}, {"HostConfig", "NanoCpus", 0}, {"HostConfig", "PidsLimit", -1},
		{"HostConfig", "CapAdd", []string{"CAP_SYS_ADMIN"}},
		{"HostConfig", "SecurityOpt", []string{"no-new-privileges", "seccomp=unconfined"}},
		{"HostConfig", "Binds", []string{"/owner/source:/work:rw"}},
		{"HostConfig", "DeviceRequests", []map[string]any{{"Capabilities": []string{"gpu"}}}},
		{"Config", "User", "0:0"}, {"Config", "Env", []string{"PROJECT_SECRET=synthetic-only"}},
	} {
		var values []map[string]any
		json.Unmarshal(raw, &values)
		values[0][unsafe.section].(map[string]any)[unsafe.field] = unsafe.value
		changed, _ := json.Marshal(values)
		if validatePodmanInspection(changed, p) == nil {
			t.Fatal("unsafe policy accepted:", unsafe.section, unsafe.field)
		}
	}
	for _, raw := range []string{`[{"Id":"first","Id":"last"}]`, `[{"Id":"first","\u0049d":"last"}]`, `[{"a":{"x":0,"x":1}}]`, `[] []`, `[` + strings.Repeat(`[`, 40) + strings.Repeat(`]`, 40) + `]`} {
		if _, e := podmanJSON([]byte(raw)); e == nil {
			t.Fatal("ambiguous or unbounded JSON accepted")
		}
	}
}

func TestPodmanVolumeRefusesHostOrForeignStorage(t *testing.T) {
	capture := podmanCapture(t, filepath.Join("..", "..", "harness", "evidence", "031-podman-amd64-discovery.json"))
	p, _ := podmanExpected(t, capture, "writer_inspect")
	for _, field := range []string{"Name", "Driver", "Scope", "Mountpoint", "UID", "GID", "Labels", "Options"} {
		var values []map[string]any
		json.Unmarshal(capture["volume_inspect"], &values)
		delete(values[0], field)
		raw, _ := json.Marshal(values)
		if validatePodmanVolume(raw, p.volume, p.label, p.transaction, p.mountpoint) == nil {
			t.Fatal("missing volume field accepted:", field)
		}
	}
	for _, opts := range []map[string]any{
		{"type": "none", "device": "/owner/source", "o": "bind"},
		{"type": "tmpfs", "device": "tmpfs", "o": workTmpfs, "UID": "65534", "GID": "65534", "SIZE": "134217728", "unexpected": "/owner/source"},
	} {
		var values []map[string]any
		json.Unmarshal(capture["volume_inspect"], &values)
		values[0]["Options"] = opts
		raw, _ := json.Marshal(values)
		if validatePodmanVolume(raw, p.volume, p.label, p.transaction, p.mountpoint) == nil {
			t.Fatal("host-backed or extra volume options accepted")
		}
	}
}
