//go:build linux

package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

// Test-only closed control. The exact owned child remains unreaped until after
// SIGTERM; no printed/API PID or process-group signal grants target authority.
func signalOwnedPodmanCLI(ctx context.Context, child *exec.Cmd, directory string, diagnostics *bytes.Buffer, joinBound time.Duration) (map[string]any, error) {
	return runOwnedPodmanRefusal(ctx, child, directory, diagnostics, joinBound, "owner-sigterm")
}
func runOwnedPodmanRefusal(ctx context.Context, child *exec.Cmd, directory string, diagnostics *bytes.Buffer, joinBound time.Duration, action string) (receipt map[string]any, err error) {
	return runOwnedPodmanRefusalStreams(ctx, child, directory, diagnostics, nil, joinBound, action)
}

func runOwnedPodmanFiniteRefusal(ctx context.Context, child *exec.Cmd, directory string, diagnostics, stdout *bytes.Buffer, joinBound time.Duration) (map[string]any, error) {
	if stdout == nil {
		return nil, Err
	}
	return runOwnedPodmanRefusalStreams(ctx, child, directory, diagnostics, stdout, joinBound, "owner-sigterm")
}

func runOwnedPodmanRefusalStreams(ctx context.Context, child *exec.Cmd, directory string, diagnostics, stdout *bytes.Buffer, joinBound time.Duration, action string) (receipt map[string]any, err error) {
	receipt = map[string]any{"control_action": action, "control_accepted": false, "child_live_before_control": false, "signal_dispatched": false, "child_live_before_signal": false, "joined_without_force": false, "owner_stderr_eof": false}
	if (action != "owner-sigterm" && action != "owner-detach" && action != "owner-hangup") || diagnostics == nil || joinBound <= 0 || joinBound > 10*time.Second {
		return receipt, Err
	}
	token := "cancel-sigterm\n"
	if action == "owner-detach" {
		token = "detach-input\n"
	}
	if action == "owner-hangup" {
		token = "terminal-hangup\n"
	}
	for _, input := range []any{child.Stdin, child.Stdout} {
		if input != nil {
			if _, ok := input.(*os.File); !ok {
				return receipt, Err
			}
		}
	}
	root, e := os.OpenRoot(directory)
	if e != nil || !securefs.PrivateRoot(root) {
		if root != nil {
			root.Close()
		}
		return receipt, Err
	}
	defer root.Close()
	control, e := securefs.OpenRootFile(root, "owner-control", os.O_RDONLY, 0)
	if e != nil {
		return receipt, Err
	}
	defer control.Close()
	identity, e := securefs.Identity(control)
	initialInfo, se := control.Stat()
	if e != nil || se != nil || !securefs.Private(control, false) || !securefs.SingleLink(control) || initialInfo.Mode().Perm() != 0600 || initialInfo.Size() != 0 {
		return receipt, Err
	}
	receipt["control_identity"] = identity
	readEnd, writeEnd, e := os.Pipe()
	if e != nil {
		return receipt, Err
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	var stdoutRead, stdoutWrite *os.File
	if stdout != nil {
		stdoutRead, stdoutWrite, e = os.Pipe()
		if e != nil {
			return receipt, e
		}
		defer stdoutRead.Close()
		defer stdoutWrite.Close()
		child.Stdout = stdoutWrite
		receipt["owner_stdout_eof"] = false
	}
	// Own stderr directly. Cmd.WaitDelay can hide forced copier closure behind
	// ExitError(1), so it is not an EOF oracle and is disabled for this child.
	child.Stderr, child.WaitDelay = writeEnd, 0
	if e = child.Start(); e != nil {
		return receipt, e
	}
	writeEnd.Close() // only the child's original stderr writer remains
	if stdoutWrite != nil {
		stdoutWrite.Close()
	}
	type captured struct {
		raw []byte
		err error
	}
	stderrDone := make(chan captured, 1)
	go func() {
		raw, e := io.ReadAll(io.LimitReader(readEnd, 65537))
		if len(raw) > 65536 {
			e = Err
		}
		stderrDone <- captured{raw, e}
	}()
	var stdoutDone chan captured
	if stdout != nil {
		stdoutDone = make(chan captured, 1)
		go func() {
			raw, e := io.ReadAll(io.LimitReader(stdoutRead, 2))
			if len(raw) != 0 {
				e = Err // any byte fails; limit exhaustion never proves empty EOF
			}
			stdoutDone <- captured{raw, e}
		}()
	}
	waited, readJoined := false, false
	stdoutJoined := stdout == nil
	consumeStdout := func(r captured) {
		stdoutJoined = true
		stdout.Write(r.raw)
		receipt["owner_stdout_eof"] = r.err == nil && len(r.raw) == 0
	}
	consume := func(r captured) {
		readJoined = true
		diagnostics.Write(r.raw)
		receipt["owner_stderr_eof"] = r.err == nil && len(r.raw) <= 65536
	}
	defer func() {
		if !waited {
			child.Process.Kill()
			child.Wait()
		}
		if !readJoined {
			readEnd.Close()
			consume(<-stderrDone)
		}
		if !stdoutJoined {
			stdoutRead.Close()
			consumeStdout(<-stdoutDone)
		}
	}()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		var info unix.Siginfo
		if unix.Waitid(unix.P_PID, child.Process.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil) != nil {
			return receipt, Err
		}
		if info.Signo != 0 {
			waited = true
			return receipt, child.Wait()
		}
		current, e := securefs.OpenRootFile(root, "owner-control", os.O_RDONLY, 0)
		if e != nil {
			return receipt, Err
		}
		id, ie := securefs.Identity(current)
		fi, fe := current.Stat()
		valid := ie == nil && fe == nil && fi.Mode().Perm() == 0600 && id == identity && securefs.Private(current, false) && securefs.SingleLink(current)
		raw, re := io.ReadAll(io.LimitReader(current, 33))
		current.Close()
		if !valid || re != nil || len(raw) > 32 || len(raw) != 0 && string(raw) != token {
			return receipt, Err
		}
		if string(raw) == token {
			info = unix.Siginfo{}
			if ctx.Err() != nil || unix.Waitid(unix.P_PID, child.Process.Pid, &info, unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, nil) != nil || info.Signo != 0 {
				return receipt, Err
			}
			receipt["child_live_before_control"], receipt["control_accepted"] = true, true
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CONTROL_ACK="+action)
			if action == "owner-sigterm" {
				receipt["child_live_before_signal"] = true
				if child.Process.Signal(unix.SIGTERM) != nil {
					return receipt, Err
				}
				receipt["signal_dispatched"] = true
			}
			joined := make(chan error, 1)
			go func() { joined <- child.Wait() }()
			joinDeadline := time.Now().Add(joinBound)
			timer := time.NewTimer(joinBound)
			defer timer.Stop()
			select {
			case e = <-joined:
				waited = true
			case <-timer.C:
				child.Process.Kill()
				<-joined
				waited = true
				return receipt, Err
			}
			select {
			case result := <-stderrDone:
				consume(result)
			case <-timer.C:
				return receipt, Err
			}
			if receipt["owner_stderr_eof"] != true {
				return receipt, Err
			}
			if stdout != nil {
				select {
				case result := <-stdoutDone:
					consumeStdout(result)
				case <-timer.C:
					return receipt, Err
				}
				if receipt["owner_stdout_eof"] != true {
					return receipt, Err
				}
			}
			if ctx.Err() != nil || !time.Now().Before(joinDeadline) {
				return receipt, Err
			}
			receipt["joined_without_force"] = true
			return receipt, e
		}
		select {
		case <-ctx.Done():
			return receipt, Err
		case <-ticker.C:
		}
	}
}

// Snapshot proof only: no Work authority, synthesized seal, retry or deletion.
func checkPodmanCancelRetention(t *testing.T, ctx context.Context, profile, state, image, tx string, argv []string, before map[string][]string, resources func(*testing.T) map[string][]string) map[string]any {
	return checkPodmanCancelRetentionMode(t, ctx, profile, state, image, tx, argv, before, resources, true)
}

// Closed test modes: PTY has stdin/tty=true; fixed-empty finite has both false.
func checkPodmanCancelRetentionMode(t *testing.T, ctx context.Context, profile, state, image, tx string, argv []string, before map[string][]string, resources func(*testing.T) map[string][]string, tty bool) map[string]any {
	t.Helper()
	api, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal("retained service binding", e)
	}
	defer api.close()
	binding, e := makeV2Binding(ctx, api, image, tx)
	if e != nil {
		t.Fatal("retained current binding", e)
	}
	j, e := loadV2Journal(state, binding)
	if e != nil {
		t.Fatal("retained full journal/lease", e)
	}
	defer j.close()
	s := j.state
	if !j.current() || j.poisoned || j.blocked || !s.work || s.phase != "running" || s.pending != "exec-start" || !regexpContainerID(s.execution) || s.resizePending || s.sealed || s.closing || s.done || s.containerAbsent || s.volumeAbsent || s.parent == nil || s.retirement == nil || s.candidate != "" {
		t.Fatal("cancellation did not retain the exact pending agent envelope")
	}
	volume := "anv-work-" + tx
	expected := map[string][]string{}
	for key, values := range before {
		expected[key] = append([]string(nil), values...)
	}
	expected["containers"] = append(expected["containers"], s.cid)
	expected["volumes"] = append(expected["volumes"], volume)
	for _, values := range expected {
		sort.Strings(values)
	}
	if !reflect.DeepEqual(resources(t), expected) {
		t.Fatal("retained exact resource sets")
	}
	container, e := observePodmanContainer(ctx, api, binding, s.cid)
	if e != nil || container.presence != podmanPresent || container.state != "running" {
		t.Fatal("retained container snapshot", e)
	}
	vol, e := observePodmanVolume(ctx, api, binding)
	if e != nil || vol.presence != podmanPresent {
		t.Fatal("retained volume snapshot", e)
	}
	workspace := kernelWorkspace{Name: volume, Label: "org.anv.run", Transaction: tx}
	_, held, e := api.holdKernel(ctx, s.cid, workspace, &s.retirement.Init, false)
	if e != nil {
		t.Fatal("retained fresh original native identity", e)
	}
	locator, le := captureNativeRetirement(binding, s.cid, s.retirement.Init, held.lifetime)
	parent, ok := held.parent.(podmanCleanupParent)
	identityOK := le == nil && reflect.DeepEqual(locator, *s.retirement) && ok && parent.identity() == *s.parent
	held.close() // proof handles never become recovered Work or cleanup authority
	if !identityOK {
		t.Fatal("retained native parent/locator changed")
	}
	_, rawExec, e := api.operation(ctx, podmanExecInspect, s.execution, nil)
	_, terminalSnapshot, se := podmanExecStateMode(rawExec, s.execution, s.cid, argv, tty, true, tty)
	value, je := podmanJSON(rawExec)
	running, typed := podmanObject(value)["Running"].(bool)
	if e != nil || se != nil || je != nil || !typed || running == terminalSnapshot {
		t.Fatal("retained exact exec snapshot is neither running nor terminal", e)
	}
	// Either snapshot documents retention only. Disconnect may deliver guest
	// stdin EOF; a later terminal observation cannot settle the old pending ACK.
	records := append([][]byte(nil), j.records...)
	intent := j.intent
	j.close()
	refusal := recoverPodmanWorkCleanup(ctx, profile, state, image, tx)
	if !errors.Is(refusal, Err) || refusal.Error() != workRefused("Podman recovery requires an unspent complete cleanup seal").Error() {
		t.Fatal("recovery refused for an unrelated reason or adopted pending work", refusal)
	}
	again, e := loadV2Journal(state, binding)
	if e != nil {
		t.Fatal("retained journal after recovery refusal", e)
	}
	defer again.close()
	if again.intent != intent || !reflect.DeepEqual(again.records, records) || !reflect.DeepEqual(again.state, s) || !reflect.DeepEqual(resources(t), expected) {
		t.Fatal("ineligible recovery changed journal identity, bytes or resources")
	}
	for i := range records {
		if !bytes.Equal(records[i], again.records[i]) {
			t.Fatal("retained record bytes changed")
		}
	}
	_, reheld, re := api.holdKernel(ctx, s.cid, workspace, &s.retirement.Init, false)
	if re != nil {
		t.Fatal("retained native identity after ineligible recovery", re)
	}
	relocated, re := captureNativeRetirement(binding, s.cid, s.retirement.Init, reheld.lifetime)
	reparent, parentOK := reheld.parent.(podmanCleanupParent)
	stable := re == nil && reflect.DeepEqual(relocated, locator) && parentOK && reparent.identity() == *s.parent
	reheld.close()
	if !stable {
		t.Fatal("ineligible recovery changed retained native init/parent/locator")
	}
	return map[string]any{"records": records, "binding": binding, "intent": intent,
		"container_id": s.cid, "volume": volume, "agent_exec_id": s.execution,
		"container_inspect_snapshot": container.inspect, "volume_inspect_snapshot": vol.inspect, "exec_inspect_snapshot": rawExec,
		"guest_exec_running_snapshot": running, "guest_exec_terminal_snapshot": terminalSnapshot,
		"native_original_identity_snapshot": true, "exact_resource_sets_retained": true,
		"cleanup_only_recovery_ineligible": true, "recovery_refusal": fmt.Sprint(refusal),
		"journal_identity_and_bytes_unchanged": true, "runtime_state": state, "fixture_base": filepath.Dir(state),
		"cleanup_completed": false, "patch_withheld": true}
}
