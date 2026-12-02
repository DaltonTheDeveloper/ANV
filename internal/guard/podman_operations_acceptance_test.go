package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// Only a disposable managed-service fixture with a generated public image and
// independently reserved transaction invokes this. No project/source/auth input.
func TestPodmanAuthenticatedLifecycle(t *testing.T) {
	profile, image, transaction := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_OPERATIONS_IMAGE"), os.Getenv("ANV_PODMAN_OPERATIONS_TRANSACTION")
	if image == "" && transaction == "" {
		t.Skip("actual source-free controlled lifecycle fixture required")
	}
	if profile == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		t.Fatal("incomplete actual lifecycle fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	w, e := newPodmanLifecycle(a, image, transaction)
	if e != nil {
		t.Fatal(e)
	}
	checks := map[string]bool{}
	observations := []kernelMeasurement{}
	custodyFacts := map[string]any{}
	v2Facts := map[string]bool{}
	nativeLocatorFacts := map[string]bool{}
	retirementFacts := map[string]any{}
	apiObservations := map[string]any{}
	forwardPrototype := map[string]any{}
	execObservations := []map[string]any{}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if w.volumeAttempted || w.containerAttempted {
			if e := w.remove(cleanup); e != nil {
				t.Error("exact lifecycle cleanup unresolved", e)
			}
		}
		b, _ := json.Marshal(map[string]any{"classification": "AUTHENTICATED_SYNTHETIC_FORWARD_PROTOTYPE_ONLY", "transaction": transaction, "container": w.cid, "volume": w.volume, "checks": checks, "kernel_measurements": observations, "finite_exec": execObservations, "retained_custody": custodyFacts, "v2_intent_metadata": v2Facts, "native_locator_metadata": nativeLocatorFacts, "provider_order_qualified": false, "native_retirement": retirementFacts, "api_observations": apiObservations, "forward_prototype": forwardPrototype, "exec_unresolved": w.execBlocked, "unknown_create_retained": w.volumeAttempted && !w.volumeAcknowledged || w.containerAttempted && !w.containerAcknowledged, "workspace_admission": false})
		fmt.Println("ANV_PODMAN_OPERATIONS_OBSERVATION=" + string(b))
	}()
	v2Facts = proveV2IntentMetadata(t, ctx, a, image, transaction)
	checks["actual_service_bound_v2_intent_storage_and_recovered_work_refusal"] = true
	apiBinding, e := makeV2Binding(ctx, a, "sha256:"+w.image, transaction)
	if e != nil {
		t.Fatal("API observation independent binding", e)
	}
	// This unallocated synthetic reference is a read-only negative control, not
	// an acknowledged resource or an allocation/cleanup token.
	negativeCID := serviceDigest([]byte("ANV-API-UNALLOCATED-REFERENCE-1/" + transaction))
	before, e := observePodmanContainer(ctx, a, apiBinding, negativeCID)
	if e != nil || before.presence != podmanAbsent {
		t.Fatal("initial exact API reference absence", e)
	}
	apiObservations["unallocated_reference_container"] = fixtureObserveContainer(t, ctx, a, apiBinding, negativeCID, "absent")
	before, e = observePodmanVolume(ctx, a, apiBinding)
	if e != nil || before.presence != podmanAbsent {
		t.Fatal("initial exact derived-volume API absence", e)
	}
	apiObservations["derived_volume_before_allocation"] = fixtureObserveVolume(t, ctx, a, apiBinding, podmanAbsent)
	apiObservations["wrong_label_derived_volume"] = fixtureWrongLabelVolume(t, ctx, a, apiBinding)
	checks["actual_api_wrong_label_volume_refused_without_adoption"] = true
	if e := w.create(ctx); e != nil {
		// This fixture owns only generated public metadata; retain its actual
		// shape on failure, before exact cleanup, to qualify native differences.
		if w.containerAcknowledged {
			if b, e := a.readContainer(ctx, w.cid); e == nil {
				t.Log("synthetic created metadata", string(b))
			}
		}
		t.Fatal("actual direct lifecycle create", e)
	}
	checks["typed_image_volume_container_create_and_prestart_policy"] = true
	apiObservations["created"] = fixtureObserveContainer(t, ctx, a, apiBinding, w.cid, "created")
	apiObservations["volume_created"] = fixtureObserveVolume(t, ctx, a, apiBinding, podmanPresent)
	if w.create(ctx) == nil {
		t.Fatal("same create instance retried")
	}
	collision, _ := newPodmanLifecycle(a, image, transaction)
	if collision.create(ctx) == nil || collision.volumeAttempted || collision.containerAttempted || w.owned(ctx) != nil {
		t.Fatal("existing resources adopted/modified")
	}
	checks["existing_resources_refused_unchanged"] = true
	if e := w.transition(ctx, podmanContainerStart); e != nil {
		t.Fatal("actual direct start", e)
	}
	workspace := kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: transaction}
	var identity *kernelIdentity
	var retained *kernelSession
	measure := func(frozen bool) {
		t.Helper()
		var m kernelMeasurement
		var e error
		if retained == nil {
			m, e = a.kernelCheck(ctx, w.cid, workspace, identity, frozen)
		} else {
			m, e = retained.check(ctx, frozen)
		}
		if e != nil {
			t.Fatal("direct lifecycle native measurement", e)
		}
		observations = append(observations, m)
		if identity == nil {
			copy := m.Identity
			identity = &copy
		}
	}
	measure(false)
	_, retained, e = a.holdKernel(ctx, w.cid, workspace, identity, false)
	if e != nil {
		t.Fatal("retained session", e)
	}
	defer retained.close()
	locator, e := w.captureRetirement(ctx, retained, false)
	if e != nil {
		t.Fatal("capture actual live retirement locator", e)
	}
	rawLocator, _ := json.Marshal(locator)
	locator, e = parseRetirementLocator(rawLocator)
	if e != nil {
		t.Fatal("actual captured locator canonical roundtrip", e)
	}
	locator, nativeLocatorFacts = proveV2NativeLocatorMetadata(t, ctx, a, locator, retained.parent.identity())
	checks["actual_captured_locator_private_storage_and_cleanup_only_reopen"] = true
	retirementFacts["locator"] = locator
	running, e := observeRetirement(ctx, a, locator)
	if e != nil || running.InitRetired || running.Domain != "populated" || running.RetiredSnapshot {
		t.Fatal("actual running retirement negative control", running, e)
	}
	retirementFacts["running"] = running
	refusals := map[string]bool{}
	for _, name := range []string{"boot", "service", "profile", "root", "mount", "ancestor", "leaf"} {
		var changed retirementLocator
		json.Unmarshal(rawLocator, &changed)
		switch name {
		case "boot":
			changed.Binding.Boot = strings.Repeat("e", 64)
		case "service":
			changed.Binding.Service = strings.Repeat("e", 64)
		case "profile":
			changed.Binding.ProfileRoot += "0"
		case "root":
			changed.Root.Inode ^= 1 << 62
		case "mount":
			changed.MountID++
		case "ancestor":
			changed.Nodes[0].Identity.Inode ^= 1 << 62
		case "leaf":
			changed.Nodes[len(changed.Nodes)-1].Identity.Inode ^= 1 << 62
		}
		if !changed.valid() {
			t.Fatal("native identity negative control must remain structurally valid", name)
		}
		if _, e := observeRetirement(ctx, a, changed); e == nil {
			t.Fatal("changed actual locator identity accepted", name)
		}
		refusals[name] = true
	}
	retirementFacts["changed_identity_refusals"] = refusals
	retirementFacts["action_barrier"] = false
	retirementFacts["cleanup_authority"] = false
	checks["actual_captured_locator_running_snapshot_and_identity_refusals"] = true
	apiObservations["running"] = fixtureObserveContainer(t, ctx, a, apiBinding, w.cid, "running")
	wrongImage := apiBinding
	wrongImage.Image = "sha256:" + strings.Repeat("e", 64)
	wrong, wrongErr := observePodmanContainer(ctx, a, wrongImage, w.cid)
	if wrongErr == nil || wrong.presence != podmanUnknown {
		t.Fatal("wrong independently expected image adopted")
	}
	apiObservations["wrong_image"] = fixtureObservationRecord(t, wrong, nil)
	wrongTX := apiBinding
	wrongTX.Transaction = strings.Repeat("e", 32)
	if wrongTX.Transaction == apiBinding.Transaction {
		wrongTX.Transaction = strings.Repeat("f", 32)
	}
	wrong, wrongErr = observePodmanContainer(ctx, a, wrongTX, w.cid)
	if wrongErr == nil || wrong.presence != podmanUnknown {
		t.Fatal("wrong expected transaction adopted")
	}
	apiObservations["wrong_transaction"] = fixtureObservationRecord(t, wrong, nil)
	badBindings := map[string]bool{}
	for _, field := range []string{"service", "boot", "root", "graph"} {
		changed := apiBinding
		switch field {
		case "service":
			changed.Service = strings.Repeat("e", 64)
			if changed.Service == apiBinding.Service {
				changed.Service = strings.Repeat("f", 64)
			}
		case "boot":
			changed.Boot = strings.Repeat("e", 64)
			if changed.Boot == apiBinding.Boot {
				changed.Boot = strings.Repeat("f", 64)
			}
		case "root":
			changed.ProfileRoot += "0"
		case "graph":
			changed.Graph += "0"
		}
		p, e := podmanObservationProfile(a, changed, w.cid)
		if e != nil {
			t.Fatal("changed-binding fixture structure", field, e)
		}
		trace := []map[string]any{}
		o := boundPodmanObserver(a, changed)
		o.read = fixtureObservationReader(t, a, &trace)
		got, e := o.container(ctx, p)
		if e == nil || got.presence != podmanUnknown || len(trace) != 0 {
			t.Fatal("changed actual binding issued a resource request", field)
		}
		badBindings[field] = true
	}
	apiObservations["changed_binding_refusals_without_resource_request"] = badBindings
	parent, e := captureVolumeParent(a.provision, w.volume)
	if e != nil {
		t.Fatal("parent capture", e)
	}
	defer parent.close()
	liveData, e := retained.data.Stat()
	if e != nil {
		t.Fatal(e)
	}
	custodyFacts["parent_identity"] = parent.identity()
	run := func(argv []string, input []byte, want int, refused bool) podmanExecResult {
		t.Helper()
		result, e := w.execFinite(ctx, argv, input)
		execObservations = append(execObservations, map[string]any{"argv": argv, "input_bytes": len(input), "wire": result.wire, "exec_id": result.id, "terminal_verified": result.terminal, "exit_code": result.code, "refused": e != nil})
		if (e != nil) != refused || !result.terminal || want >= 0 && result.code != want || want < 0 && (result.code < 125 || result.code > 127) {
			if result.id != "" {
				if _, raw, inspectErr := a.operation(ctx, podmanExecInspect, result.id, nil); inspectErr == nil {
					t.Log("synthetic exec inspect", string(raw))
				}
			}
			t.Fatalf("actual finite exec status: %v terminal=%v code=%d wire=%+v", e, result.terminal, result.code, result.wire)
		}
		return result
	}
	for _, input := range [][]byte{nil, []byte("synthetic input\n"), append(bytes.Repeat([]byte("synthetic block\n"), 4000), []byte{0, 17, 31, 127, 255}...)} {
		result := run([]string{"/probe", "exec-io"}, input, 0, false)
		var facts struct {
			UID, GID   int
			Cwd        string
			Env        []string
			StdinBytes int    `json:"stdin_bytes"`
			StdinSHA   string `json:"stdin_sha256"`
		}
		if json.Unmarshal(result.out, &facts) != nil {
			t.Fatal("actual exec environment/cwd probe")
		}
		h := sha256.Sum256(input)
		wantEnv := []string{workHome, workTemp, "HOSTNAME=anv", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
		sort.Strings(wantEnv)
		if facts.UID != 65534 || facts.GID != 65534 || facts.Cwd != "/work" || !reflect.DeepEqual(facts.Env, wantEnv) || facts.StdinBytes != len(input) || facts.StdinSHA != hex.EncodeToString(h[:]) || string(result.stderr) != "synthetic exec stderr\n" {
			t.Fatal("actual input/env/workdir differs from constructed request")
		}
	}
	for _, code := range []int{1, 124, 125, 126, 127} {
		run([]string{"/probe", "exec-io", fmt.Sprint(code)}, nil, code, code >= 125)
	}
	checks["finite_input_output_environment_and_bound_agent_exits"] = true
	fixture := t.TempDir()
	source := filepath.Join(fixture, "source")
	snapshot := filepath.Join(fixture, "snapshot")
	os.Mkdir(source, 0700)
	original := []byte("synthetic original\n")
	if os.WriteFile(filepath.Join(source, "exec-picked.txt"), original, 0600) != nil {
		t.Fatal("original control")
	}
	digest, e := stage.Create(source, snapshot, []string{"exec-picked.txt"})
	if e != nil {
		t.Fatal(e)
	}
	run([]string{"/probe", "exec-seed"}, original, 0, false)
	run([]string{"/probe", "exec-test"}, nil, 1, false)
	run([]string{"/probe", "exec-edit"}, []byte("synthetic edited\n"), 0, false)
	run([]string{"/probe", "exec-test"}, nil, 0, false)
	run([]string{"/probe", "exec-aliases"}, nil, 0, false)
	checks["actual_edit_test_before_after_and_subprocess"] = true
	run([]string{"/nonexistent-anv-synthetic-command"}, nil, -1, true)
	for _, fault := range []string{"transaction", "image", "name", "mountpoint", "cid"} {
		old := *w
		switch fault {
		case "transaction":
			w.transaction = strings.Repeat("e", 32)
		case "image":
			w.image = strings.Repeat("e", 64)
		case "name":
			w.name = "anv-" + strings.Repeat("e", 32)
		case "mountpoint":
			w.mountpoint += "-foreign"
		case "cid":
			w.cid = strings.Repeat("e", 64)
		}
		e := w.transition(ctx, podmanContainerPause)
		*w = old
		if e == nil {
			t.Fatal("changed independent ownership accepted", fault)
		}
	}
	measure(false)
	checks["changed_resource_expectations_refused_without_pause"] = true
	if e := w.transition(ctx, podmanContainerPause); e != nil {
		t.Fatal("actual direct pause", e)
	}
	measure(true)
	apiObservations["paused"] = fixtureObserveContainer(t, ctx, a, apiBinding, w.cid, "paused")
	// Only generated fixture metadata is changed. Test a separate session so
	// permanent refusal cannot be mistaken for restored admission authority.
	_, fault, e := a.holdKernel(ctx, w.cid, workspace, identity, true)
	if e != nil {
		t.Fatal(e)
	}
	parentPath := filepath.Dir(w.mountpoint)
	if os.Chmod(parentPath, 0755) != nil {
		t.Fatal("parent mode control")
	}
	refused := fault.held(ctx) != nil
	if os.Chmod(parentPath, 0700) != nil {
		t.Fatal("restore fixture parent")
	}
	stillRefused := fault.held(ctx) != nil
	fault.close()
	if !refused || !stillRefused || parent.current(a.provision, w.volume) != nil {
		t.Fatal("parent mode or permanent session refusal")
	}
	custodyFacts["changed_parent_mode_refused_permanently"] = true
	content, e := w.frozenFile(ctx, "exec-picked.txt", identity)
	if e != nil {
		t.Fatal("actual frozen archive", e)
	}
	if string(content) != "synthetic edited\nsynthetic child verified\n" {
		t.Fatal("actual archive bytes")
	}
	for _, relative := range []string{"parent-alias/file.txt", "leaf-alias", "hard-original.txt", "hard-alias.txt"} {
		if _, e := w.frozenFile(ctx, relative, identity); e == nil || !strings.Contains(e.Error(), "frozen selected path metadata") {
			t.Fatal("actual frozen alias did not reach expected refusal", relative, e)
		}
	}
	checks["actual_frozen_archive_and_parent_leaf_hardlink_refusals"] = true
	baseline, e := stage.Load(snapshot, digest)
	if e != nil {
		t.Fatal(e)
	}
	patch, e := baseline.Patch(map[string][]byte{"exec-picked.txt": content})
	if e != nil || len(patch) == 0 {
		t.Fatal("validated patch", e)
	}
	apply := filepath.Join(fixture, "manual-apply")
	os.Mkdir(apply, 0700)
	os.WriteFile(filepath.Join(apply, "exec-picked.txt"), original, 0600)
	command := exec.CommandContext(ctx, "/usr/bin/patch", "--batch", "--forward", "-p1")
	command.Dir = apply
	command.Stdin = bytes.NewReader(patch)
	if command.Run() != nil {
		t.Fatal("actual system patch application")
	}
	applied, _ := os.ReadFile(filepath.Join(apply, "exec-picked.txt"))
	retainedOriginal, _ := os.ReadFile(filepath.Join(source, "exec-picked.txt"))
	if !bytes.Equal(applied, content) || !bytes.Equal(retainedOriginal, original) {
		t.Fatal("manual patch/original retention")
	}
	if _, e := stage.Load(snapshot, digest); e != nil {
		t.Fatal("retained snapshot changed", e)
	}
	checks["applicable_manual_patch_and_original_snapshot_retention"] = true
	if e := w.transition(ctx, podmanContainerUnpause); e != nil {
		t.Fatal("actual direct unpause", e)
	}
	measure(false)
	if e := w.transition(ctx, podmanContainerPause); e != nil {
		t.Fatal("actual direct final pause", e)
	}
	measure(true)
	checks["retained_kernel_session_through_exec_and_frozen_export"] = true
	checks["actual_authenticated_transitions_same_native_process"] = true
	if e := w.transition(ctx, podmanContainerUnpause); e != nil {
		t.Fatal("actual direct cleanup unpause", e)
	}
	// Release live mount/process handles before daemon unmount. Parent metadata
	// custody has its own lifetime and remains held through exact teardown.
	retained.close()
	if retained.held(ctx) == nil {
		t.Fatal("closed session reused")
	}
	custodyFacts["closed_session_refused"] = true
	fixtureStopOwnedContainer(t, ctx, w)
	apiObservations["administrator_stop"] = map[string]any{"scope": "fixture-only", "method": "POST", "resource": "containers/" + w.cid + "/stop?timeout=0", "acknowledged": true, "controller_data_handles_closed": true}
	apiObservations["exited"] = fixtureObserveContainer(t, ctx, a, apiBinding, w.cid, "exited")
	apiObservations["volume_after_stop"] = fixtureObserveVolume(t, ctx, a, apiBinding, podmanPresent)
	apiObservations["removed_between_reads"] = fixtureDisappearanceBetweenReads(t, ctx, w, apiBinding)
	checks["actual_api_mixed_exists_inspect_sequence_remains_unknown"] = true
	if e := w.removeContainer(ctx); e != nil {
		t.Fatal("container-only teardown", e)
	}
	apiObservations["container_removed"] = fixtureObserveContainer(t, ctx, a, apiBinding, w.cid, "absent")
	// This follows the existing error-free, normally acknowledged teardown,
	// with controller data handles closed. It does not qualify lost/error DELETE,
	// late actions, durable locator publication or a recovery action barrier.
	retired, e := observeRetirement(ctx, a, locator)
	if e != nil || !retired.InitRetired || !retired.RetiredSnapshot || retired.Domain != "absent" && retired.Domain != "empty" {
		t.Fatal("actual retirement after normal acknowledged teardown", retired, e)
	}
	retirementFacts["after_normal_acknowledged_delete"] = retired
	retirementFacts["separate_synthetic_kernel_tree_controls"] = proveRetirementTreeControls(t, ctx, a, locator)
	checks["actual_native_retired_snapshot_after_normal_acknowledged_delete"] = true
	if parent.current(a.provision, w.volume) != nil {
		t.Fatal("parent changed across actual unmount")
	}
	stoppedData, e := os.Stat(w.mountpoint)
	if e != nil || os.SameFile(liveData, stoppedData) {
		t.Fatal("actual live tmpfs identity did not retire", e)
	}
	if f, e := openKernelVolume(a.provision, w.volume); e == nil {
		f.Close()
		t.Fatal("unmounted data accepted as live tmpfs")
	}
	custodyFacts["parent_identity_after_unmount"] = parent.identity()
	custodyFacts["live_data_identity_changed_after_unmount"] = true
	apiObservations["volume_after_verified_unmount"] = fixtureObserveVolume(t, ctx, a, apiBinding, podmanPresent)
	if e := w.remove(ctx); e != nil {
		t.Fatal("actual direct exact removal/absence", e)
	}
	apiObservations["volume_removed"] = fixtureObserveVolume(t, ctx, a, apiBinding, podmanAbsent)
	checks["actual_api_created_running_paused_exited_and_absence_snapshots"] = true
	if parent.current(a.provision, w.volume) == nil {
		t.Fatal("removed native parent accepted")
	}
	custodyFacts["removed_parent_refused"] = true
	checks["native_parent_custody_survives_unmount_and_refuses_changes"] = true
	checks["exact_container_then_volume_removal_and_absence"] = true
	forwardPrototype = fixtureJournaledForward(t, ctx, a, image, transaction)
	checks["actual_forward_prototype_basic_durable_order_only"] = true
}
