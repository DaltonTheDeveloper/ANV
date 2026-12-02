//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This test-only observer runs a fixed image sleep in a fresh memory volume.
// No project, tool session, source copy or output map is admitted here. A
// failed capture remains a failed product capability, never a passing profile.
func TestReviewedWorkspaceNativeMountObservation(t *testing.T) {
	image := os.Getenv("ANV_TEST_REVIEWED_IMAGE")
	if image == "" {
		t.Skip("actual root native Docker fixture is separate from unit/core proof")
	}
	if !nativeChangesSupported() || !imageID.MatchString(image) {
		t.Fatal("native root fixture prerequisites")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := newDockerClient(t.TempDir())
	if client.validate(ctx, image, "") != nil {
		t.Fatal("synthetic immutable image policy")
	}
	native, err := prepareNativeChanges(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		native.close()
		t.Fatal(err)
	}
	tx := hex.EncodeToString(token)
	name, volume := "anv-"+tx, "anv-work-"+tx
	var cid, mountpoint string
	volumeACK, paused := false, false
	observation := map[string]any{"scope": "source-free metadata observation only", "image": image}
	sets := func(ctx context.Context) ([][]byte, error) {
		var result [][]byte
		for _, args := range [][]string{{"ps", "-aq", "--no-trunc", "--filter=label=org.anv.run"}, {"volume", "ls", "-q", "--filter=label=org.anv.run"}} {
			b, err := dockerOutput(ctx, client, args...)
			if err != nil {
				return nil, err
			}
			rows := strings.Fields(string(b))
			// Docker's resource ordering is immaterial; compare exact sets.
			sort.Strings(rows)
			result = append(result, []byte(strings.Join(rows, "\n")))
		}
		return result, nil
	}
	before, beforeErr := sets(ctx)
	defer func() {
		clean, stop := context.WithTimeout(context.Background(), 25*time.Second)
		defer stop()
		closed := native.close() == nil
		ok := closed
		if cid != "" {
			owned, err := ownedContainer(clean, client, name, tx, cid)
			if err != nil || owned != cid {
				ok = false
			} else {
				if paused && client.command(clean, "unpause", cid).Run() != nil {
					ok = false
				}
				if client.command(clean, "rm", "--force", cid).Run() != nil {
					ok = false
				}
			}
		}
		if volumeACK {
			current, err := client.volume(clean, volume, tx)
			if err != nil || mountpoint != "" && current != mountpoint {
				ok = false
			} else if client.command(clean, "volume", "rm", volume).Run() != nil {
				ok = false
			}
		}
		after, err := sets(clean)
		restored := beforeErr == nil && err == nil && len(before) == 2 && len(after) == 2 && bytes.Equal(before[0], after[0]) && bytes.Equal(before[1], after[1])
		observation["original_handles_closed"] = closed
		observation["resources_restored"] = ok && restored
		encoded, err := json.Marshal(observation)
		if err != nil || len(encoded) > 32768 {
			t.Error("bounded observation encoding")
		} else {
			t.Logf("ANV_REVIEWED_MOUNT_OBSERVATION=%s", encoded)
		}
		if !ok || !restored {
			t.Error("exact observer cleanup or resource comparison failed; no unknown create adoption")
		}
	}()
	if beforeErr != nil {
		t.Fatal("initial source-free resource sets")
	}
	ack, err := dockerOutput(ctx, client, "volume", "create", "--driver=local", "--label=org.anv.run="+tx, "--opt=type=tmpfs", "--opt=device=tmpfs", "--opt=o="+workTmpfs, volume)
	if err != nil || strings.TrimSpace(string(ack)) != volume {
		t.Fatal("volume create not acknowledged; do not adopt an unknown result")
	}
	volumeACK = true
	mountpoint, err = client.volume(ctx, volume, tx)
	if err != nil {
		t.Fatal("original memory-volume policy")
	}
	args, err := client.workArgs(image, volume)
	if err != nil {
		t.Fatal(err)
	}
	index := len(args) - 2
	args = append(append(append([]string(nil), args[:index]...), "--name="+name, "--label=org.anv.run="+tx), args[index:]...)
	ack, err = dockerOutput(ctx, client, args...)
	created := strings.TrimSpace(string(ack))
	if err != nil || !regexpContainerID(created) {
		t.Fatal("container create not acknowledged; do not adopt an unknown result")
	}
	cid = created
	if client.inspect(ctx, cid, nil, volume, mountpoint) != nil || client.command(ctx, "start", cid).Run() != nil {
		t.Fatal("original source-free container policy/start")
	}
	denied, err := dockerOutput(ctx, client, "exec", "--user=65534:65534", "--workdir=/work", cid, "/probe", "reviewed-mount-denied")
	if err != nil || string(denied) != "ANV_REVIEWED_GUEST_MOUNT_EPERM\n" {
		t.Fatal("synthetic guest mount denial did not execute")
	}
	observation["guest_mount_eperm"] = true
	if client.command(ctx, "pause", cid).Run() != nil {
		t.Fatal("original source-free container pause")
	}
	paused = true
	err = native.capture(ctx, cid, volume, mountpoint, tx, image)
	if err != nil && !strings.Contains(err.Error(), "original guest mountinfo") {
		t.Fatal("capture did not reach original guest mountinfo", err)
	}
	observation["native_capture_pass"] = err == nil
	if err != nil {
		observation["native_capture_error"] = err.Error()
	}
	if native.init == nil || native.guestData == nil {
		t.Fatal("original init/guest handles absent")
	}
	bracket := func() {
		t.Helper()
		raw, err := dockerOutput(ctx, client, "inspect", cid)
		pid, pe := dockerChangesPID(raw, cid, tx, image, volume, mountpoint, true)
		birth, be := kernelBirth(native.init, native.initPID)
		freeze, fe := kernelRead(native.group, "cgroup.freeze", 4096)
		events, ee := kernelRead(native.group, "cgroup.events", 4096)
		members, me := kernelRead(native.group, "cgroup.procs", 4096)
		host, he := changesStamp(native.data)
		guest, ge := changesStamp(native.guestData)
		hostMount, hm := retirementFSMount(native.data, unix.TMPFS_MAGIC)
		guestMount, gm := retirementFSMount(native.guestData, unix.TMPFS_MAGIC)
		status, statusErr := kernelRead(native.init, "status", 32768)
		if err != nil || pe != nil || be != nil || pid != native.initPID || birth != native.initBirth || native.daemonCurrent(ctx) != nil ||
			!changesPIDLive(native.initPIDFD) || fe != nil || ee != nil || me != nil || string(freeze) != "1\n" || kernelFrozen(events, true) != nil || kernelMembers(members, pid) != nil ||
			he != nil || ge != nil || hm != nil || gm != nil || host != native.dataStamp || guest != host || !host.approved(true) || hostMount != native.hostMount || guestMount != native.guestMount || statusErr != nil || kernelStatus(status) != nil {
			t.Fatal("original PID/daemon/CID/effective-freeze/held-tmpfs metadata bracket")
		}
		for ns, original := range native.initNamespaces {
			guest, err := native.init.Readlink("ns/" + ns)
			own, oe := os.Readlink("/proc/self/ns/" + ns)
			if err != nil || oe != nil || guest != original || (guest != own) != (ns != "user") {
				t.Fatal("original private namespace metadata bracket")
			}
		}
	}
	bracket()
	data, err := kernelRead(native.init, "mountinfo", 1<<20)
	if err != nil {
		t.Fatal("original guest metadata read")
	}
	var workRows []string
	var rootFlags []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[4] == "/work" {
			if len(line) > 4096 {
				t.Fatal("work metadata row bound")
			}
			workRows = append(workRows, line)
		}
		if len(fields) >= 6 && fields[4] == "/" {
			if len(fields[5]) > 256 {
				t.Fatal("guest root flags bound")
			}
			// The summary omits layer paths. The separate bounded raw guest
			// table deliberately retains its exact kernel-visible metadata,
			// including overlay paths for this fresh public synthetic image.
			rootFlags = append(rootFlags, fields[5])
		}
	}
	if len(workRows) != 1 || len(rootFlags) == 0 || len(rootFlags) > 8 {
		t.Fatal("selected guest metadata cardinality")
	}
	observation["guest_work_rows"] = workRows
	observation["guest_root_flags"] = rootFlags
	guestHash := sha256.Sum256(data)
	observation["guest_table_sha256"] = hex.EncodeToString(guestHash[:])
	observation["guest_table_bytes"] = len(data)
	evidence, err := os.OpenRoot(os.Getenv("ANV_TEST_REVIEWED_EVIDENCE_DIR"))
	if err != nil {
		t.Fatal("test-only evidence directory")
	}
	raw, err := evidence.OpenFile("guest-mountinfo.raw", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		evidence.Close()
		t.Fatal("exclusive test-only raw metadata evidence")
	}
	written, writeErr := raw.Write(data)
	// Nonsecret source-free metadata must remain readable by the outer
	// uploader even if this test fails before the producer finalizer runs.
	// Only this newly exclusive-created inode is affected; the fresh evidence
	// directory remains owner-private. The producer later applies final0600.
	modeErr := raw.Chmod(0644)
	syncErr, fileClose := raw.Sync(), raw.Close()
	rootClose := evidence.Close()
	if written != len(data) || writeErr != nil || modeErr != nil || syncErr != nil || fileClose != nil || rootClose != nil {
		t.Fatal("complete raw metadata evidence write/sync/close")
	}
	self, err := kernelRoot("/proc/self", unix.PROC_SUPER_MAGIC)
	if err != nil {
		t.Fatal("observer proc root")
	}
	hostData, err := kernelRead(self, "mountinfo", 1<<20)
	closed := self.Close()
	if err != nil || closed != nil {
		t.Fatal("observer mount metadata read/close")
	}
	var hostRows []string
	for _, line := range strings.Split(string(hostData), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[4] == mountpoint {
			if len(line) > 4096 {
				t.Fatal("host work metadata row bound")
			}
			hostRows = append(hostRows, line)
		}
	}
	if len(hostRows) != 1 {
		t.Fatal("selected host metadata cardinality")
	}
	observation["host_work_rows"] = hostRows
	observation["host_mount_id"] = native.hostMount
	observation["guest_mount_id"] = native.guestMount
	observation["original_tmpfs_device"] = native.dataStamp.Device
	observation["original_tmpfs_inode"] = native.dataStamp.Inode
	bracket()
	observation["original_frozen_brackets_verified"] = true
	observation["original_cid"] = cid
	observation["transaction"] = tx
	if observation["native_capture_pass"] == true {
		observation["propagation_control"] = reviewedPropagationControl(t, ctx, native)
	}
}
