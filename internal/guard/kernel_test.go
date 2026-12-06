package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

const kernelTestStatus = "Name:\tsleep\nUid:\t65534\t65534\t65534\t65534\nGid:\t65534\t65534\t65534\t65534\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nNSpid:\t1234\t1\n"
const kernelTestMounts = "24 1 0:21 / / ro,relatime - overlay overlay rw,lowerdir=synthetic\n36 24 0:22 / /work rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=131072k,mode=700,uid=65534,gid=65534,inode64\n"
const kernelTestNetwork = "Inter-|   Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"

func TestKernelRequiredStatusAndPrivilegeRefusals(t *testing.T) {
	if kernelStatus([]byte(kernelTestStatus)) != nil {
		t.Fatal("status parser positive control")
	}
	primary := strings.Replace(kernelTestStatus, "Groups:\t\n", "Groups:\t65534\n", 1)
	if kernelStatus([]byte(primary)) != nil {
		t.Fatal("redundant primary GID control")
	}
	for _, groups := range []string{"0", "12345", "65534 0", "65534 65534", "065534", "65534 12345"} {
		if kernelStatus([]byte(strings.Replace(kernelTestStatus, "Groups:\t\n", "Groups:\t"+groups+"\n", 1))) == nil {
			t.Fatal("additional/noncanonical group authority accepted")
		}
	}
	for _, key := range []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "NSpid"} {
		for _, fault := range []string{"missing", "duplicate", "unsafe"} {
			t.Run(key+"/"+fault, func(t *testing.T) {
				lines := strings.Split(strings.TrimSuffix(kernelTestStatus, "\n"), "\n")
				var changed []string
				for _, line := range lines {
					if strings.HasPrefix(line, key+":") {
						if fault == "missing" {
							continue
						}
						if fault == "duplicate" {
							changed = append(changed, line)
						} else {
							line = key + ":\t65534"
							if key == "Groups" {
								line = key + ":\t0"
							}
							if strings.HasPrefix(key, "Cap") {
								line = key + ":\t0000000000000001"
							}
						}
					}
					changed = append(changed, line)
				}
				if kernelStatus([]byte(strings.Join(changed, "\n")+"\n")) == nil {
					t.Fatal("unsafe required status accepted")
				}
			})
		}
	}
}
func TestKernelMountAndNetworkRefusals(t *testing.T) {
	if kernelMounts([]byte(kernelTestMounts)) != nil || kernelNetwork([]byte(kernelTestNetwork)) != nil {
		t.Fatal("mount/network parser positive control")
	}
	if kernelMountsBound([]byte(kernelTestMounts), "0:22") != nil || kernelMountsBound([]byte(kernelTestMounts), "0:23") == nil {
		t.Fatal("exact tmpfs mount device binding")
	}
	faults := []string{
		strings.Replace(kernelTestMounts, "/ / ro,", "/ / rw,", 1),
		strings.Replace(kernelTestMounts, "/work rw,", "/work ro,", 1),
		strings.Replace(kernelTestMounts, "- tmpfs tmpfs", "- ext4 /host", 1),
		strings.Replace(kernelTestMounts, "size=131072k", "size=0", 1),
		strings.Replace(kernelTestMounts, "mode=700", "mode=777", 1),
		strings.Replace(kernelTestMounts, "uid=65534", "uid=0", 1),
		strings.Replace(kernelTestMounts, "gid=65534", "gid=0", 1),
		strings.Replace(kernelTestMounts, "nosuid,", "", 1),
		strings.Replace(kernelTestMounts, "nodev,", "", 1),
		strings.Replace(kernelTestMounts, "/work rw,", "/work rw,noexec,", 1),
		strings.Replace(kernelTestMounts, "mode=700", "mode=700,mode=777", 1),
		kernelTestMounts + strings.Split(kernelTestMounts, "\n")[1] + "\n",
		strings.Split(kernelTestMounts, "\n")[0] + "\n",
		kernelTestMounts + "37 36 0:23 / /work/nested rw - tmpfs tmpfs rw\n",
		kernelTestMounts + "37 24 0:99 / /unexpected rw,nosuid,nodev - tmpfs tmpfs rw,size=1m\n",
		kernelTestMounts + "37 24 0:21 /generated/hostname /etc/hostname rw - overlay overlay rw\n",
	}
	for i, bad := range faults {
		if kernelMounts([]byte(bad)) == nil {
			t.Fatal("unsafe mount accepted", i)
		}
	}
	for _, tag := range []string{"shared:10", "master:10", "propagate_from:10", "unbindable", "unknown:10"} {
		bad := strings.Replace(kernelTestMounts, "relatime - tmpfs", "relatime "+tag+" - tmpfs", 1)
		if kernelMounts([]byte(bad)) == nil {
			t.Fatal("nonprivate/unsupported workspace propagation accepted", tag)
		}
	}
	for _, bad := range []string{"", strings.Replace(kernelTestNetwork, "    lo:", "  eth0:", 1), kernelTestNetwork + "  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"} {
		if kernelNetwork([]byte(bad)) == nil {
			t.Fatal("unexpected network accepted")
		}
	}
}
func TestKernelExplicitIncidentalMountSchema(t *testing.T) {
	incidental := "40 24 0:40 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n" +
		"41 40 0:40 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw\n" +
		"42 24 0:42 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro\n" +
		"43 42 0:43 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n" +
		"44 24 0:44 / /dev ro,nosuid - tmpfs tmpfs rw,size=65536k,mode=755\n" +
		"45 44 0:45 / /dev/pts rw,nosuid,noexec - devpts devpts rw,gid=5,mode=620,ptmxmode=666\n" +
		"46 44 0:46 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw,size=65536k,mode=1777\n" +
		"47 24 0:21 /generated/hostname /etc/hostname ro - overlay overlay rw\n"
	incidental += "48 40 0:7 /null /proc/kcore ro,relatime - devtmpfs udev rw,mode=755\n" +
		"49 42 0:49 / /sys/dev/block ro,relatime - tmpfs tmpfs rw,size=0k\n"
	if kernelMountsBound([]byte(kernelTestMounts+incidental), "0:22") != nil {
		t.Fatal("explicit incidental schema control")
	}
	for _, bad := range []string{strings.Replace(incidental, "/sys ro,", "/sys rw,", 1), strings.Replace(incidental, "/etc/hostname ro", "/etc/hostname rw", 1), strings.Replace(incidental, "size=65536k,mode=1777", "size=0,mode=1777", 1), strings.Replace(incidental, "mode=755", "mode=777", 1), strings.Replace(incidental, "/dev/pts rw,nosuid,noexec", "/dev/pts rw,nosuid", 1)} {
		if kernelMounts([]byte(kernelTestMounts+bad)) == nil {
			t.Fatal("unsafe incidental mount accepted")
		}
	}
	for _, bad := range []string{strings.Replace(incidental, "/dev ro,", "/dev rw,", 1), strings.Replace(incidental, "/proc/kcore ro,", "/proc/kcore rw,", 1), strings.Replace(incidental, "size=0k", "size=1m", 1)} {
		if kernelMounts([]byte(kernelTestMounts+bad)) == nil {
			t.Fatal("writable/nonempty masked kernel mount accepted")
		}
	}
}
func TestKernelCgroupRootAndMembershipRefusals(t *testing.T) {
	good := []byte("30 24 0:30 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n")
	if kernelCgroupMount(good, "0:30") != nil {
		t.Fatal("cgroup root mapping control")
	}
	for _, bad := range [][]byte{nil, []byte(strings.Replace(string(good), "0:30", "0:31", 1)), []byte(strings.Replace(string(good), " / /sys/", " /subtree /sys/", 1)), append(append([]byte{}, good...), good...)} {
		if kernelCgroupMount(bad, "0:30") == nil {
			t.Fatal("ambiguous cgroup mount root accepted")
		}
	}
	if kernelMembers([]byte("1234\n5678\n"), 1234) != nil {
		t.Fatal("known process membership control")
	}
	for _, bad := range []string{"", "5678\n", "1234\n1234\n", "-1\n1234\n", "1234.0\n", "2147483648\n1234\n"} {
		if kernelMembers([]byte(bad), 1234) == nil {
			t.Fatal("ambiguous/foreign membership accepted")
		}
	}
}
func TestKernelCgroupAndFrozenStateBindings(t *testing.T) {
	id := strings.Repeat("a", 64)
	valid := "0::/libpod_parent/libpod-" + id + "\n"
	if got, e := kernelCgroup([]byte(valid), id); e != nil || got != "/libpod_parent/libpod-"+id {
		t.Fatal("native cgroup parser control")
	}
	for _, bad := range []string{"", strings.Replace(valid, "0::", "1:memory:", 1), strings.Replace(valid, "/libpod_parent/", "/../", 1), strings.Replace(valid, id, strings.Repeat("b", 64), 1), valid + "1:cpu:/foreign\n", strings.Replace(valid, "libpod_parent", "space path", 1)} {
		if _, e := kernelCgroup([]byte(bad), id); e == nil {
			t.Fatal("foreign/ambiguous cgroup accepted")
		}
	}
	for _, frozen := range []bool{false, true} {
		value := "0"
		if frozen {
			value = "1"
		}
		good := []byte("populated 1\nfrozen " + value + "\n")
		if kernelFrozen(good, frozen) != nil {
			t.Fatal("freezer parser control")
		}
		for _, bad := range [][]byte{nil, []byte("frozen " + value + "\n"), []byte("populated 0\nfrozen " + value + "\n"), append(append([]byte{}, good...), []byte("frozen "+value+"\n")...)} {
			if kernelFrozen(bad, frozen) == nil {
				t.Fatal("ambiguous/empty freezer state accepted")
			}
		}
		if kernelFrozen(good, !frozen) == nil {
			t.Fatal("wrong effective frozen state accepted")
		}
	}
}
func TestPodmanLivePIDRequiresExactNativeState(t *testing.T) {
	id := strings.Repeat("c", 64)
	for _, paused := range []bool{false, true} {
		status := "running"
		if paused {
			status = "paused"
		}
		original := map[string]any{"Id": id, "State": map[string]any{"Status": status, "Running": !paused, "Paused": paused, "Restarting": false, "Dead": false, "Pid": 1234}}
		b, _ := json.Marshal(original)
		if pid, e := podmanLivePID(b, id, paused); e != nil || pid != 1234 {
			t.Fatal("live state parser control")
		}
		for _, fault := range []string{"identity", "missing", "zero", "negative", "fraction", "oversize", "string", "restart", "running", "paused"} {
			var v map[string]any
			json.Unmarshal(b, &v)
			state := v["State"].(map[string]any)
			switch fault {
			case "identity":
				v["Id"] = strings.Repeat("d", 64)
			case "missing":
				delete(state, "Pid")
			case "zero":
				state["Pid"] = 0
			case "negative":
				state["Pid"] = -1
			case "fraction":
				state["Pid"] = 1.5
			case "oversize":
				state["Pid"] = int64(1) << 40
			case "string":
				state["Pid"] = "1234"
			case "restart":
				state["Restarting"] = true
			case "running":
				state["Running"] = paused
			case "paused":
				state["Paused"] = !paused
			}
			bad, _ := json.Marshal(v)
			if _, e := podmanLivePID(bad, id, paused); e == nil {
				t.Fatal("unsafe live identity accepted", fault)
			}
		}
	}
}
