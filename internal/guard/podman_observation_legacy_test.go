package guard

// Pinned pre-extraction validator from0860ba5; differential tests only.
// Shared parsing/mount helpers are unchanged by the observation increment.
import (
	"encoding/json"
	"path"
	"reflect"
	"strings"
)

func preObservationCreatedInspection(raw []byte, p podmanProfile) error {
	if !regexpContainerID(p.container) || !regexpContainerID(p.image) || !podmanTransaction(p.label, p.transaction) || !path.IsAbs(p.ociRuntime) || path.Clean(p.ociRuntime) != p.ociRuntime || strings.ContainsAny(p.ociRuntime, "\x00\r\n") {
		return Err
	}
	c := podmanOne(raw)
	if !podmanFields(c, map[string]any{"Id": p.container, "Image": p.image, "Pod": "", "IsInfra": false, "IsService": false, "OCIRuntime": p.ociRuntime, "EffectiveCaps": nil, "BoundingCaps": nil, "Dependencies": []any{}}) {
		return Err
	}
	if !podmanFields(podmanObject(c["State"]), map[string]any{"Status": "created", "Running": false, "Paused": false, "Restarting": false, "Pid": json.Number("0")}) {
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
