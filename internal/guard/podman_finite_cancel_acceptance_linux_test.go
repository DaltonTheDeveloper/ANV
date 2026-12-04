//go:build linux

package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const finiteCancelReadyPath = "anv-finite-ready"
const finiteCancelReadyPayload = "ANV finite guest writes completed\n"

// Live diagnostic prefix only. Never acquire the active owner's lease or
// promote these complete-looking bytes into an ACK, result or cleanup grant.
func finiteCancelPacingPrefix(state string) (binding v2Binding, observed v2JournalState, complete bool, err error) {
	root, e := os.OpenRoot(state)
	if e != nil {
		return binding, observed, false, e
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if !securefs.PrivateRoot(root) {
		return binding, observed, false, Err
	}
	directory, e := root.Open(".")
	if e != nil {
		return binding, observed, false, e
	}
	entries, e := directory.ReadDir(133)
	closed := directory.Close()
	if e != nil || closed != nil || len(entries) > 132 {
		return binding, observed, false, Err
	}
	var names []string
	tx := ""
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".podman-v2.poison") {
			return binding, observed, false, Err
		}
		candidate, suffix, ok := strings.Cut(name, ".podman-v2.")
		if !ok || !strings.HasSuffix(suffix, ".json") {
			continue
		}
		if !podmanTransaction("org.anv.run", candidate) || tx != "" && candidate != tx {
			return binding, observed, false, Err
		}
		tx = candidate
		names = append(names, name)
	}
	if len(names) == 0 {
		return binding, observed, false, nil
	}
	if len(names) > v2RecordCount {
		return binding, observed, false, Err
	}
	sort.Strings(names)
	previousFile, previousSHA := "", ""
	for i, name := range names {
		if name != fmt.Sprintf("%s.podman-v2.%03d.json", tx, i) {
			return binding, observed, false, Err
		}
		before, e := root.Lstat(name)
		if e != nil || !before.Mode().IsRegular() {
			return binding, observed, false, Err
		}
		raw, identity, e := v2Read(root, name, v2NativeRecordLimit)
		if e != nil {
			return binding, observed, false, e
		}
		after, e := root.Lstat(name)
		if e != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || before.Mode() != after.Mode() {
			return binding, observed, false, Err
		}
		if before.Size() != after.Size() || before.ModTime() != after.ModTime() {
			return binding, observed, false, nil
		}
		record, e := parseV2Record(raw, identity, i, previousFile, previousSHA)
		if e != nil {
			return binding, observed, false, nil // publication may still be in progress
		}
		if i == 0 {
			binding = record.Intent.Binding
			if binding.Transaction != tx {
				return binding, observed, false, Err
			}
		}
		observed, e = applyV2Record(observed, record, binding)
		if e != nil {
			return binding, observed, false, e
		}
		previousFile, previousSHA = identity, serviceDigest(raw)
	}
	return binding, observed, true, nil
}

// Close every observational reference before handing control to the signal
// collector. These handles must not manufacture later resource retention.
func closeFiniteCancelObserver(held *kernelSession) error {
	if held == nil || held.closed {
		return Err
	}
	parent, parentOK := held.parent.(podmanCleanupParent)
	lifetime, lifetimeOK := held.lifetime.(podmanCleanupLifetime)
	if !parentOK || !lifetimeOK || held.data == nil {
		held.close()
		return Err
	}
	held.closed = true
	return errors.Join(held.data.Close(), lifetime.closeChecked(), parent.closeChecked())
}

func finiteCancelReadySnapshot(ctx context.Context, api *podmanAPI, binding v2Binding, s v2JournalState, argv []string) (proof map[string]any, ready bool, err error) {
	if !s.work || s.phase != "running" || s.pending != "exec-start" || s.resizePending || s.sealed || s.closing || s.done || s.parent == nil || s.retirement == nil || !regexpContainerID(s.execution) {
		return nil, false, nil
	}
	current, e := makeV2Binding(ctx, api, binding.Image, binding.Transaction)
	if e != nil || current != binding {
		return nil, false, Err
	}
	_, raw, e := api.operation(ctx, podmanExecInspect, s.execution, nil)
	if e != nil {
		return nil, false, e
	}
	value, e := podmanJSON(raw)
	process := podmanObject(podmanObject(value)["ProcessConfig"])
	if e != nil {
		return nil, false, e
	}
	if process["entrypoint"] != argv[0] || !orderedExecArgs(process["arguments"], argv[1:]) {
		return nil, false, nil // a seed exec is not the agent readiness point
	}
	_, terminal, e := podmanExecStateMode(raw, s.execution, s.cid, argv, false, true, false)
	running, typed := podmanObject(value)["Running"].(bool)
	if e != nil || !typed || terminal {
		return nil, false, Err
	}
	if !running {
		return nil, false, nil
	}
	workspace := kernelWorkspace{Name: "anv-work-" + binding.Transaction, Label: "org.anv.run", Transaction: binding.Transaction}
	_, held, e := api.holdKernel(ctx, s.cid, workspace, &s.retirement.Init, false)
	if e != nil {
		return nil, false, e
	}
	defer func() { err = errors.Join(err, closeFiniteCancelObserver(held)) }()
	locator, e := captureNativeRetirement(binding, s.cid, s.retirement.Init, held.lifetime)
	if e != nil || !reflect.DeepEqual(locator, *s.retirement) || held.parent.identity() != *s.parent {
		return nil, false, Err
	}
	if _, e = held.check(ctx, false); e != nil {
		return nil, false, e
	}
	payload, present, e := readChangeCandidate(ctx, held.data, finiteCancelReadyPath)
	if e != nil {
		return nil, false, e
	}
	if !present {
		return nil, false, nil
	}
	if string(payload) != finiteCancelReadyPayload {
		return nil, false, Err
	}
	if _, e = held.check(ctx, false); e != nil {
		return nil, false, e
	}
	_, raw, e = api.operation(ctx, podmanExecInspect, s.execution, nil)
	_, terminal, stateError := podmanExecStateMode(raw, s.execution, s.cid, argv, false, true, false)
	value, jsonError := podmanJSON(raw)
	if e != nil || stateError != nil || jsonError != nil || terminal || podmanObject(value)["Running"] != true || ctx.Err() != nil {
		return nil, false, Err
	}
	return map[string]any{"binding": binding, "container_id": s.cid, "agent_exec_id": s.execution, "agent_argv": append([]string(nil), argv...), "exec_inspect_before_control": append([]byte(nil), raw...), "parent_custody": s.parent, "retirement": locator, "guest_running_before_control": true, "guest_post_write_marker_observed": true, "ready_path": finiteCancelReadyPath, "ready_payload_sha256": serviceDigest(payload), "pacing_only_no_result_or_cleanup_authority": true}, true, nil
}

func waitFiniteCancelReady(ctx context.Context, profile, state, image string, argv []string) (proof map[string]any, err error) {
	api, e := newPodmanAPI(ctx, profile)
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, api.provision.root.Close()) }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		binding, s, complete, e := finiteCancelPacingPrefix(state)
		if e != nil {
			return nil, e
		}
		if complete {
			if binding.Image != image {
				return nil, Err
			}
			proof, ready, e := finiteCancelReadySnapshot(ctx, api, binding, s, argv)
			if e != nil {
				return nil, e
			}
			if ready {
				return proof, nil
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func runFiniteOwnerCancel(t *testing.T, ctx context.Context, c finiteOwnerCLIControl, state string, candidates []string) (transaction string, argv []string, diagnostic []byte, receipt, readyProof map[string]any, err error) {
	t.Helper()
	for _, name := range []string{finiteCancelReadyPath, finiteCancelReadyPath + "-pending"} {
		if _, exists := c.originals[name]; exists {
			return "", nil, nil, nil, nil, Err
		}
		for _, candidate := range candidates {
			if candidate == name {
				return "", nil, nil, nil, nil, Err
			}
		}
	}
	planPath, patchPath := filepath.Join(c.base, "owner-plan.json"), filepath.Join(c.base, "owner-review.patch")
	if os.WriteFile(planPath, c.plan, 0600) != nil {
		return "", nil, nil, nil, nil, Err
	}
	args := []string{"--runtime-state", state, "--podman-profile", c.profile}
	if c.projected {
		args = append(args, "project-work-changes", filepath.Join(c.owner, "owner.pub"))
	} else {
		args = append(args, "work-changes")
	}
	args = append(args, c.snapshot, c.digest, c.image, planPath, serviceDigest(c.plan), patchPath)
	argv = []string{"/work-probe", "reviewed-change", "finite-cli-owner-cancel", filepath.Join(c.source, "config.env"), filepath.Join(c.owner, "vault.bin"), c.key}
	args = append(args, argv...)
	control, e := os.OpenFile(filepath.Join(c.base, "owner-control"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", argv, nil, nil, nil, e
	}
	controlCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type readiness struct {
		proof map[string]any
		err   error
	}
	observer := make(chan readiness, 1)
	go func() {
		proof, e := waitFiniteCancelReady(controlCtx, c.profile, state, c.image, argv)
		// waitFiniteCancelReady has returned only after all observer handles close.
		if e == nil {
			proof["observer_handles_closed_before_token"] = true
			identity, identityError := securefs.Identity(control)
			info, statError := control.Stat()
			if identityError != nil || statError != nil || !securefs.Private(control, false) || !securefs.SingleLink(control) || info.Size() != 0 || info.Mode().Perm() != 0600 {
				e = Err
			} else {
				proof["control_identity"] = identity
				n, writeError := control.WriteString("cancel-sigterm\n")
				e = errors.Join(writeError, control.Sync())
				if n != len("cancel-sigterm\n") {
					e = Err
				}
			}
		}
		e = errors.Join(e, control.Close())
		if e != nil {
			cancel()
		}
		observer <- readiness{proof, e}
	}()
	child := exec.CommandContext(ctx, c.cli, args...)
	child.Env = c.env
	var stderr, stdout bytes.Buffer
	receipt, err = runOwnedPodmanFiniteRefusal(controlCtx, child, c.base, &stderr, &stdout, 10*time.Second)
	cancel()
	observed := <-observer
	readyProof = observed.proof
	if observed.err != nil || stdout.Len() != 0 || receipt == nil || receipt["owner_stdout_eof"] != true {
		err = Err
	}
	if readyProof != nil {
		transaction = readyProof["binding"].(v2Binding).Transaction
	}
	diagnostic = append([]byte(nil), stderr.Bytes()...)
	if _, e := os.Lstat(patchPath); !os.IsNotExist(e) {
		err = Err
	}
	return transaction, argv, diagnostic, receipt, readyProof, err
}
