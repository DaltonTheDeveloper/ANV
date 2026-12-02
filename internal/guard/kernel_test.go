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
	}
	for i, bad := range faults {
		if kernelMounts([]byte(bad)) == nil {
			t.Fatal("unsafe mount accepted", i)
		}
	}
	for _, bad := range []string{"", strings.Replace(kernelTestNetwork, "    lo:", "  eth0:", 1), kernelTestNetwork + "  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"} {
		if kernelNetwork([]byte(bad)) == nil {
			t.Fatal("unexpected network accepted")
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
