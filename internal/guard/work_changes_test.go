package guard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestReviewedWorkspaceMountDiagnostics(t *testing.T) {
	root := "10 1 0:1 / / ro - overlay overlay ro\n"
	work := "11 10 0:7 / /work rw,nosuid,nodev - tmpfs tmpfs rw,size=131072k,mode=700,uid=65534,gid=65534\n"
	if _, err := dockerChangesMount([]byte(root+work), "/work", "0:7", true); err != nil {
		t.Fatal("positive private mount", err)
	}
	for _, test := range []struct{ before, after, reason string }{
		{" - tmpfs", " shared:123 - tmpfs", "guest private propagation"},
		{"rw,nosuid,nodev", "rw,nodev", "required mount flag nosuid"},
		{"0:7", "0:8", "work mount device"},
		{"tmpfs tmpfs", "tmpfs synthetic-untrusted-value", "work mount source"},
		{"mode=700", "mode=755", "tmpfs private mode"},
		{"uid=65534", "uid=synthetic-untrusted-value", "tmpfs user"},
		{"gid=65534", "gid=synthetic-untrusted-value", "tmpfs group"},
		{"size=131072k", "size=1k", "tmpfs size"},
	} {
		raw := root + strings.Replace(work, test.before, test.after, 1)
		_, err := dockerChangesMount([]byte(raw), "/work", "0:7", true)
		if !errors.Is(err, Err) || err.Error() != "guard refused: reviewed workspace "+test.reason || strings.Contains(err.Error(), "synthetic-untrusted-value") {
			t.Fatal("closed phase/refusal contract", test.reason, err)
		}
	}
}

func TestReviewedWorkspacePropagationBinding(t *testing.T) {
	root := "10 1 0:1 / / ro - overlay overlay ro\n"
	work := "11 10 0:7 / /work rw,nosuid,nodev master:123 - tmpfs tmpfs rw,size=131072k,mode=700,uid=65534,gid=65534\n"
	guest, err := dockerChangesMount([]byte(root+work), "/work", "0:7", true)
	if err != nil || guest.Propagation != "master:123" || dockerChangesPropagation("shared:123", guest.Propagation) != nil || dockerChangesPropagation("", "") != nil {
		t.Fatal("private/bound one-way shape", guest, err)
	}
	for _, pair := range [][2]string{{"shared:124", "master:123"}, {"", "master:123"}, {"shared:123", "shared:123"}, {"shared:123", "master:123 shared:4"}, {"shared:123", "master:123 propagate_from:4"}, {"shared:123 master:4", "master:123"}, {"shared:0123", "master:123"}, {"shared:123", "master:0123"}, {"shared:0", "master:0"}} {
		if err := dockerChangesPropagation(pair[0], pair[1]); !errors.Is(err, Err) {
			t.Fatal("unbound/shared/ambiguous propagation admitted", pair, err)
		}
	}
	for _, tag := range []string{"shared:123", "master:123 shared:4", "master:123 propagate_from:4", "master:0123", "master:0", "unbindable"} {
		if _, err := dockerChangesMount([]byte(root+strings.Replace(work, "master:123", tag, 1)), "/work", "0:7", true); !errors.Is(err, Err) {
			t.Fatal("unsupported guest shape", tag, err)
		}
	}
}

func changesInspection(t *testing.T) (map[string]any, string, string, string, string, string) {
	t.Helper()
	cid, tx, image := strings.Repeat("a", 64), strings.Repeat("b", 32), "sha256:"+strings.Repeat("c", 64)
	volume := "anv-work-" + tx
	mountpoint := "/var/lib/docker/volumes/" + volume + "/_data"
	row := map[string]any{
		"Id": cid, "Image": image,
		"Config": map[string]any{"User": "65534:65534", "Env": []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", workHome, workTemp}, "WorkingDir": "/work", "Labels": map[string]any{"org.anv.run": tx}},
		"State":  map[string]any{"Running": true, "Paused": true, "Pid": 1234, "Restarting": false, "OOMKilled": false, "Dead": false, "Error": ""},
		"Mounts": []any{map[string]any{"Name": volume, "Driver": "local", "Type": "volume", "Source": mountpoint, "Destination": "/work", "RW": true}},
		"HostConfig": map[string]any{"Mounts": []any{map[string]any{"Type": "volume", "Source": volume, "Target": "/work", "ReadOnly": false, "VolumeOptions": map[string]any{"NoCopy": true}}},
			"Tmpfs": map[string]string{}, "Privileged": false, "ReadonlyRootfs": true, "NetworkMode": "none", "PidMode": "", "IpcMode": "none", "UTSMode": "", "CgroupnsMode": "private",
			"CapAdd": []string{}, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges=true"}, "Binds": []string{}, "Devices": []any{}, "DeviceRequests": []any{}, "PublishAllPorts": false, "Memory": 268435456, "NanoCpus": 1000000000, "PidsLimit": 64},
	}
	return row, cid, tx, image, volume, mountpoint
}

func TestReviewedWorkspaceDockerMetadata(t *testing.T) {
	for _, field := range []string{"positive", "Id", "Image", "Running", "Paused", "Restarting", "OOMKilled", "Dead", "Pid", "Error", "missing-running", "wrong-label", "host-mount", "env"} {
		t.Run(field, func(t *testing.T) {
			row, cid, tx, image, volume, mountpoint := changesInspection(t)
			state := row["State"].(map[string]any)
			switch field {
			case "Id", "Image":
				row[field] = strings.Repeat("d", 64)
			case "Running", "Paused":
				state[field] = false
			case "Restarting", "OOMKilled", "Dead":
				state[field] = true
			case "Pid":
				state[field] = 0
			case "Error":
				state[field] = "synthetic failure"
			case "missing-running":
				delete(state, "Running")
			case "wrong-label":
				row["Config"].(map[string]any)["Labels"] = map[string]string{"org.anv.run": strings.Repeat("d", 32)}
			case "host-mount":
				row["Mounts"].([]any)[0].(map[string]any)["Type"] = "bind"
			case "env":
				row["Config"].(map[string]any)["Env"] = []string{"API_KEY=synthetic-only"}
			}
			raw, e := json.Marshal([]any{row})
			if e != nil {
				t.Fatal(e)
			}
			pid, e := dockerChangesPID(raw, cid, tx, image, volume, mountpoint, true)
			if field == "positive" {
				if e != nil || pid != 1234 {
					t.Fatal("valid paused native state", e)
				}
			} else if e == nil {
				t.Fatal("unsafe native state accepted")
			}
		})
	}
	row, cid, tx, image, volume, mountpoint := changesInspection(t)
	row["State"].(map[string]any)["Paused"] = false
	raw, _ := json.Marshal([]any{row})
	if _, e := dockerChangesPID(raw, cid, tx, image, volume, mountpoint, false); e != nil {
		t.Fatal("running positive", e)
	}
	for _, p := range []string{"/docker/" + cid, "/system.slice/docker-" + cid + ".scope"} {
		if actual, e := dockerChangesCgroup([]byte("0::"+p+"\n"), cid); e != nil || actual != p {
			t.Fatal("native cgroup positive", e)
		}
	}
	for _, raw := range []string{"0::/libpod-" + cid + "\n", "0::/docker/" + cid + "/child\n", "0::/docker/" + cid + "\n0::/other\n", "1:cpu:/docker/" + cid + "\n"} {
		if _, e := dockerChangesCgroup([]byte(raw), cid); e == nil {
			t.Fatal("wrong cgroup accepted")
		}
	}
}

func TestReviewedWorkspaceListenerAndMounts(t *testing.T) {
	header := "Num RefCount Protocol Flags Type St Inode Path\n"
	listen := "0000000000000000: 00000002 00000000 00010000 0001 01 12345 /run/docker.sock\n"
	connected := "0000000000000001: 00000003 00000000 00000000 0001 03 67890 /run/docker.sock\n"
	spaced := "0000000000000002: 00000002 00000000 00010000 0001 01 67891 /tmp/ordinary socket\n"
	if inode, e := dockerChangesListener([]byte(header + listen + spaced)); e != nil || inode != "12345" {
		t.Fatal("unrelated spaced socket", e)
	}
	if inode, e := dockerChangesListener([]byte(header + listen + connected)); e != nil || inode != "12345" {
		t.Fatal("listener with accepted connection", e)
	}
	for _, raw := range []string{header + connected, header + listen + listen, header + strings.ReplaceAll(listen, "/run/docker.sock", "/tmp/socket"), header + strings.ReplaceAll(listen, "/run/docker.sock", "/run/docker.sock "), header + strings.ReplaceAll(listen, "/run/docker.sock", " /run/docker.sock"), header + strings.ReplaceAll(listen, "00010000", "00010001"), header + strings.ReplaceAll(listen, "12345", "0"), "wrong\n" + listen} {
		if _, e := dockerChangesListener([]byte(raw)); e == nil {
			t.Fatal("unbound listener accepted")
		}
	}
	root := "10 1 0:1 / / ro - overlay overlay ro\n"
	work := "11 10 0:7 / /work rw,nosuid,nodev - tmpfs tmpfs rw,size=131072k,mode=700,uid=65534,gid=65534\n"
	if result, e := dockerChangesMount([]byte(root+work), "/work", "0:7", true); e != nil || result.ID != 11 {
		t.Fatal("private guest mount", e)
	}
	host := strings.ReplaceAll(work, "/work", "/var/lib/docker/volumes/owned/_data")
	host = strings.Replace(host, " - tmpfs", " shared:20 master:3 - tmpfs", 1)
	if result, e := dockerChangesMount([]byte(host), "/var/lib/docker/volumes/owned/_data", "0:7", false); e != nil || result.Propagation != "shared:20 master:3" {
		t.Fatal("shared host mount", e)
	}
	for _, raw := range []string{root + work + work, root + strings.Replace(work, "0:7", "0:8", 1), root + strings.Replace(work, " - tmpfs", " shared:1 - tmpfs", 1), root + work + strings.Replace(work, "/work", "/work/child", 1), root + strings.Replace(work, "size=131072k", "size=262144k", 1), root + strings.Replace(work, "rw,nosuid,nodev", "rw,nodev", 1), strings.Replace(root, " ro ", " rw ", 1) + work} {
		if _, e := dockerChangesMount([]byte(raw), "/work", "0:7", true); e == nil {
			t.Fatal("unsafe mount accepted")
		}
	}
}

func TestReviewedWorkspaceCandidateEnvelope(t *testing.T) {
	files := map[string][]byte{"main.txt": []byte("before\n")}
	if !validChangeCandidates(files, []string{"main.txt", "nested/new.txt"}) {
		t.Fatal("valid union refused")
	}
	for _, paths := range [][]string{nil, {}, {"else.txt"}, {"main.txt", "../outside"}, {"main.txt", "main.txt"}, {"main.txt", ".env"}, {"main.txt", strings.Repeat("a", 256)}} {
		if validChangeCandidates(files, paths) {
			t.Fatal("unsafe/incomplete union accepted")
		}
	}
}
