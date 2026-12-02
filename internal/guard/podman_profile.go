package guard

// This is Podman4.9.3's observed pre-start metadata schema, not Docker's.
// No production client selects Podman yet. Metadata alone cannot attest server
// configuration, effective kernel isolation, frozen export or a desktop VM.
import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"reflect"
	"sort"
	"strings"
)

type podmanProfile struct {
	container, image, transaction, label, ociRuntime string
	volume, mountpoint                               string
	readOnlyVolume                                   bool
	workspace                                        bool
}

// Parsing preserves key spelling, rejects duplicate keys (including escaped
// equivalents), missing/null required fields, trailing data and excessive depth.
// Unknown metadata remains allowed; required policy fields are checked below.
func podmanJSON(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > 2<<20 {
		return nil, Err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 32 {
			return nil, Err
		}
		t, e := d.Token()
		if e != nil {
			return nil, Err
		}
		switch t {
		case json.Delim('{'):
			m := map[string]any{}
			for d.More() {
				key, e := d.Token()
				name, ok := key.(string)
				if e != nil || !ok {
					return nil, Err
				}
				if _, exists := m[name]; exists {
					return nil, Err
				}
				value, e := read(depth + 1)
				if e != nil {
					return nil, e
				}
				m[name] = value
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, Err
			}
			return m, nil
		case json.Delim('['):
			a := []any{}
			for d.More() {
				v, e := read(depth + 1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, Err
			}
			return a, nil
		case json.Delim('}'), json.Delim(']'):
			return nil, Err
		default:
			return t, nil
		}
	}
	v, e := read(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, Err
	}
	return v, nil
}

func podmanObject(value any) map[string]any {
	m, _ := value.(map[string]any)
	return m
}
func podmanOne(raw []byte) map[string]any {
	v, e := podmanJSON(raw)
	a, ok := v.([]any)
	if e != nil || !ok || len(a) != 1 {
		return nil
	}
	return podmanObject(a[0])
}
func podmanFields(actual map[string]any, required map[string]any) bool {
	if actual == nil {
		return false
	}
	for key, want := range required {
		got, present := actual[key]
		if !present || !reflect.DeepEqual(got, want) {
			return false
		}
	}
	return true
}
func podmanStrings(value any, expected []string) bool {
	a, ok := value.([]any)
	if !ok || len(a) != len(expected) {
		return false
	}
	got := make([]string, len(a))
	for i, v := range a {
		s, ok := v.(string)
		if !ok {
			return false
		}
		got[i] = s
	}
	want := append([]string(nil), expected...)
	sort.Strings(got)
	sort.Strings(want)
	return reflect.DeepEqual(got, want)
}
func podmanTransaction(label, token string) bool {
	return (label == "org.anv.run" || label == "org.anv.discovery") && len(token) == 32 && regexpContainerID(token+token)
}

func validatePodmanInspection(raw []byte, p podmanProfile) error {
	c := podmanOne(raw)
	if !podmanFields(podmanObject(c["State"]), map[string]any{"Status": "created", "Running": false, "Paused": false, "Restarting": false, "Pid": json.Number("0")}) {
		return Err
	}
	return validatePodmanObjectPolicy(c, p)
}

// Common immutable policy only. The original create gate and the separate
// API-snapshot observer each retain their own explicit state requirements.
func validatePodmanObjectPolicy(c map[string]any, p podmanProfile) error {
	if !regexpContainerID(p.container) || !regexpContainerID(p.image) || !podmanTransaction(p.label, p.transaction) || !path.IsAbs(p.ociRuntime) || path.Clean(p.ociRuntime) != p.ociRuntime || strings.ContainsAny(p.ociRuntime, "\x00\r\n") {
		return Err
	}
	if !podmanFields(c, map[string]any{"Id": p.container, "Image": p.image, "Pod": "", "IsInfra": false, "IsService": false, "OCIRuntime": p.ociRuntime, "EffectiveCaps": nil, "BoundingCaps": nil, "Dependencies": []any{}}) {
		return Err
	}
	config := podmanObject(c["Config"])
	// Preserve the original / discovery profile. The separate fixed sleeping
	// workspace requires /work and its exact HOME/TMPDIR variant, never either.
	workdir := "/"
	env := []string{"HOME=/", "HOSTNAME=anv", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	if p.workspace {
		if p.volume == "" || p.readOnlyVolume || !podmanFields(c, map[string]any{"Path": "/bin/sleep"}) || !podmanStrings(c["Args"], []string{"3600"}) {
			return Err
		}
		workdir = "/work"
		env = []string{workHome, workTemp, "HOSTNAME=anv", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
		if h, present := config["Healthcheck"]; present && h != nil && !podmanStrings(podmanObject(h)["Test"], []string{"NONE"}) {
			return Err
		}
	}
	if !podmanFields(config, map[string]any{"User": "65534:65534", "WorkingDir": workdir, "Hostname": "anv", "Domainname": "", "Tty": false, "Volumes": nil}) || !podmanFields(podmanObject(config["Labels"]), map[string]any{p.label: p.transaction}) || !podmanStrings(config["Env"], env) {
		return Err
	}
	h := podmanObject(c["HostConfig"])
	if !podmanFields(h, map[string]any{
		"Privileged": false, "PublishAllPorts": false, "ReadonlyRootfs": true,
		"NetworkMode": "none", "PidMode": "private", "UTSMode": "private", "IpcMode": "none", "CgroupMode": "private", "CgroupManager": "cgroupfs", "UsernsMode": "",
		"Memory": json.Number("268435456"), "NanoCpus": json.Number("1000000000"), "CpuPeriod": json.Number("100000"), "CpuQuota": json.Number("100000"), "PidsLimit": json.Number("64"), "OomKillDisable": false,
		"AutoRemove": false, "ContainerIDFile": "", "VolumesFrom": nil, "Links": nil,
		"Tmpfs": map[string]any{}, "PortBindings": map[string]any{}, "Devices": []any{}, "CapAdd": []any{}, "GroupAdd": []any{}, "Dns": []any{}, "DnsOptions": []any{}, "DnsSearch": []any{}, "ExtraHosts": []any{}, "CgroupConf": nil,
	}) || !podmanFields(podmanObject(h["RestartPolicy"]), map[string]any{"Name": "", "MaximumRetryCount": json.Number("0")}) || !podmanFields(podmanObject(h["LogConfig"]), map[string]any{"Type": "none"}) {
		return Err
	}
	// Podman expands ALL to its default capability names; Docker returns ALL.
	if !podmanStrings(h["CapDrop"], []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT"}) || !podmanStrings(h["SecurityOpt"], []string{"no-new-privileges"}) {
		return Err
	}
	// Unknown versions must not smuggle a second mount/device representation.
	for _, key := range []string{"Mounts", "DeviceRequests"} {
		if v, exists := h[key]; exists && v != nil && !reflect.DeepEqual(v, []any{}) {
			return Err
		}
	}
	return validatePodmanMounts(c, h, p)
}

// Live kernel measurement shares only this exact mount schema. The complete
// pre-start profile remains mandatory before any source intake.
func validatePodmanMounts(c, h map[string]any, p podmanProfile) error {
	if p.volume == "" {
		if p.mountpoint != "" || p.readOnlyVolume || !podmanFields(c, map[string]any{"Mounts": []any{}}) || !podmanFields(h, map[string]any{"Binds": []any{}}) {
			return Err
		}
		return nil
	}
	if !podmanVolumeName(p.volume, p.transaction) || !path.IsAbs(p.mountpoint) || path.Clean(p.mountpoint) != p.mountpoint || strings.ContainsAny(p.mountpoint, "\x00\r\n") {
		return Err
	}
	mounts, ok := c["Mounts"].([]any)
	if !ok || len(mounts) != 1 || !podmanFields(podmanObject(mounts[0]), map[string]any{"Type": "volume", "Name": p.volume, "Driver": "local", "Source": p.mountpoint, "Destination": "/work", "RW": !p.readOnlyVolume, "Propagation": "rprivate", "Mode": ""}) || !podmanStrings(podmanObject(mounts[0])["Options"], []string{"nocopy", "nosuid", "nodev", "rbind"}) {
		return Err
	}
	access := "rw"
	if p.readOnlyVolume {
		access = "ro"
	}
	if !podmanStrings(h["Binds"], []string{p.volume + ":/work:" + access + ",nocopy,rprivate,nosuid,nodev,rbind"}) {
		return Err
	}
	return nil
}

func podmanVolumeName(name, token string) bool {
	return name == "anv-work-"+token || name == "anv-discovery-"+token
}

func validatePodmanVolume(raw []byte, name, label, token, mountpoint string) error {
	if !podmanTransaction(label, token) || !podmanVolumeName(name, token) || !path.IsAbs(mountpoint) || path.Clean(mountpoint) != mountpoint || strings.ContainsAny(mountpoint, "\x00\r\n") {
		return Err
	}
	v := podmanOne(raw)
	if !podmanFields(v, map[string]any{"Name": name, "Driver": "local", "Scope": "local", "Mountpoint": mountpoint, "UID": json.Number("65534"), "GID": json.Number("65534")}) || !podmanFields(podmanObject(v["Labels"]), map[string]any{label: token}) {
		return Err
	}
	expected := map[string]any{"type": "tmpfs", "device": "tmpfs", "o": workTmpfs, "UID": "65534", "GID": "65534", "SIZE": "134217728"}
	if !reflect.DeepEqual(v["Options"], expected) {
		return Err
	}
	return nil
}
