//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

// Actual integrated finite normal-flow acceptance, never public admission,
// interactive/PTY proof, a live model or complete cancellation qualification.
func TestPodmanWorkNormalNative(t *testing.T) {
	profile, image, cli := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_WORK_IMAGE"), os.Getenv("ANV_PODMAN_WORK_CLI")
	if image == "" {
		t.Skip("dedicated actual controlled native Podman Work fixture required")
	}
	if !nativeChangesSupported() || profile == "" || !imageID.MatchString(image) || !filepath.IsAbs(cli) {
		t.Fatal("incomplete actual native Work fixture")
	}
	shard := os.Getenv("ANV_PODMAN_WORK_SHARD")
	projectedCases := []bool{}
	needRecovery := shard == "recovery"
	pty := strings.HasPrefix(shard, "pty-")
	ptyRejectedShard := shard == "pty-legacy-rejected" || shard == "pty-signed-rejected"
	finiteRejectedShard := shard == "cli-legacy-rejected" || shard == "cli-signed-rejected"
	finiteAuthorityShard := shard == "cli-legacy-authority" || shard == "cli-signed-authority"
	finiteCLIShard := shard == "cli-legacy" || shard == "cli-signed" || finiteAuthorityShard
	finiteCancelShard := shard == "finite-legacy-cancel" || shard == "finite-signed-cancel"
	authorityShard := strings.HasSuffix(shard, "-authority")
	detachShard := strings.HasSuffix(shard, "-detach")
	hangupShard := strings.HasSuffix(shard, "-hangup")
	retainedMode := "owner-sigterm"
	if detachShard {
		retainedMode = "owner-detach"
	}
	if hangupShard {
		retainedMode = "owner-hangup"
	}
	cancelShard := strings.HasSuffix(shard, "-cancel") || detachShard || hangupShard
	modes := []string{"full", "stream-failure", "all-deleted", "noop"}
	if finiteRejectedShard {
		modes = []string{"rejected-125", "rejected-130", "rejected-255"}
	}
	if finiteAuthorityShard {
		modes = []string{"plan-change"}
		if shard == "cli-signed-authority" {
			modes = append(modes, "signer-change")
		}
	}
	if finiteCancelShard {
		modes = []string{"owner-sigterm"}
	}
	if pty {
		mode := os.Getenv("ANV_PODMAN_WORK_PTY_MODE")
		if ptyRejectedShard && mode != "rejected-125" && mode != "rejected-130" && mode != "rejected-255" || !ptyRejectedShard && (cancelShard && mode != retainedMode || !cancelShard && ((!authorityShard && mode != "full" && mode != "stream-failure") || (authorityShard && mode != "plan-change" && mode != "signer-change") || mode == "signer-change" && shard != "pty-signed-authority")) {
			t.Fatal("explicit independent PTY owner case required")
		}
		modes = []string{mode}
	}
	switch shard {
	case "legacy", "cli-legacy-rejected", "cli-legacy", "cli-legacy-authority", "pty-legacy", "pty-legacy-rejected", "pty-legacy-authority", "pty-legacy-cancel", "pty-legacy-detach", "pty-legacy-hangup", "finite-legacy-cancel":
		projectedCases = []bool{false}
	case "signed", "cli-signed-rejected", "cli-signed", "cli-signed-authority", "pty-signed", "pty-signed-rejected", "pty-signed-authority", "pty-signed-cancel", "pty-signed-detach", "pty-signed-hangup", "finite-signed-cancel":
		projectedCases = []bool{true}
	case "recovery":
	default:
		t.Fatal("explicit actual Work acceptance shard required")
	}
	expectedCases := len(projectedCases) * len(modes)
	cliBytes, e := os.ReadFile(cli)
	if e != nil || len(cliBytes) == 0 || len(cliBytes) > serviceToolByteLimit {
		t.Fatal("actual owner CLI bytes")
	}
	cliDigest := serviceDigest(cliBytes)
	t.Setenv("API_KEY", "synthetic-host-only")
	t.Setenv("ANV_SYNTHETIC_LEAK", "synthetic-host-only")
	parent := context.Background()
	if pty || finiteCancelShard {
		var stop context.CancelFunc
		parent, stop = signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
		defer stop() // fixture failure requests joined cancellation, never cleanup proof
		if hangupShard {
			signal.Ignore(syscall.SIGHUP)
			defer signal.Reset(syscall.SIGHUP)
		}
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "API_KEY=synthetic-host-only", "ANV_SYNTHETIC_LEAK=synthetic-host-only"}
	command := func(t *testing.T, argv []string, input []byte) []byte {
		t.Helper()
		c := exec.CommandContext(ctx, argv[0], argv[1:]...)
		c.Env, c.Stdin = env, bytes.NewReader(input)
		out, e := c.Output()
		if e != nil || len(out) > 1<<20 {
			t.Fatalf("synthetic owner command failed: %s (%T)", argv[0], e)
		}
		return out
	}
	resources := func(t *testing.T) map[string][]string {
		t.Helper()
		result := map[string][]string{}
		for kind, args := range map[string][]string{
			"containers": {"ps", "-aq", "--no-trunc", "--filter=label=org.anv.run"},
			"volumes":    {"volume", "ls", "-q", "--filter=label=org.anv.run"},
		} {
			argv := append([]string{"/usr/bin/podman", "--remote", "--url=unix://" + filepath.Join(profile, "service.sock")}, args...)
			result[kind] = strings.Fields(string(command(t, argv, nil)))
			sort.Strings(result[kind])
		}
		return result
	}
	rows := []map[string]any{}
	var capabilityProof map[string]any
	recoveryCases := []map[string]any{}
	recovery := false
	defer func() {
		observation := map[string]any{"classification": "ACTUAL_NATIVE_PODMAN_FINITE_NORMAL_WORK_COMPONENT_ONLY", "shard": shard, "expected_case_count": expectedCases, "uid": os.Geteuid(), "image": image, "cases": rows, "unspent_seal_cleanup_only_recovery": recovery, "qualification_pass": !cancelShard && !t.Failed() && len(rows) == expectedCases && recovery == needRecovery, "public_work_admitted": false, "pty_qualified": false, "active_cancellation_cleanup_qualified": false, "full_product_completion": false}
		if shard == "legacy" {
			observation["source_free_owner_capability"] = capabilityProof
		}
		if needRecovery {
			observation["cleanup_only_recovery_cases"] = recoveryCases
			observation["cleanup_only_owner_cli_sha256"] = cliDigest
		}
		if pty {
			observation["classification"] = "ACTUAL_NATIVE_PODMAN_INTERACTIVE_NORMAL_COMPONENT_ONLY"
			observation["interactive_normal_only"] = !authorityShard && !cancelShard && !ptyRejectedShard
			if ptyRejectedShard {
				observation["classification"] = "ACTUAL_NATIVE_PODMAN_PTY_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY"
				observation["rejected_result_cleanup_only"] = true
			}
			observation["retained_refusal_pass"] = cancelShard && !t.Failed() && len(rows) == expectedCases
			if cancelShard {
				observation["classification"] = "ACTUAL_NATIVE_PODMAN_OWNER_CANCEL_RETAINED_REFUSAL_ONLY"
			}
			observation["postrun_authority_refusal_only"] = authorityShard
			if authorityShard {
				observation["classification"] = "ACTUAL_NATIVE_PODMAN_POSTRUN_AUTHORITY_REFUSAL_COMPONENT_ONLY"
			}
			observation["owner_cli_used"] = true
			observation["owner_cli_sha256"] = cliDigest
		}
		if !pty {
			observation["finite_owner_cli_used"] = finiteCLIShard || finiteCancelShard || finiteRejectedShard
			observation["finite_owner_cli_sha256"] = cliDigest
		}
		if finiteCLIShard {
			observation["classification"] = "ACTUAL_NATIVE_PODMAN_FINITE_OWNER_NORMAL_COMPONENT_ONLY"
		}
		if finiteAuthorityShard {
			observation["classification"] = "ACTUAL_NATIVE_PODMAN_FINITE_OWNER_AUTHORITY_REFUSAL_COMPONENT_ONLY"
			observation["postrun_authority_refusal_only"] = true
		}
		if finiteRejectedShard {
			observation["classification"] = "ACTUAL_NATIVE_PODMAN_FINITE_REJECTED_RESULT_CLEANUP_COMPONENT_ONLY"
			observation["rejected_result_cleanup_only"] = true
		}
		if finiteCancelShard {
			observation["classification"] = "ACTUAL_NATIVE_PODMAN_FINITE_CANCEL_RETAINED_REFUSAL_ONLY"
			observation["retained_refusal_pass"] = !t.Failed() && len(rows) == expectedCases
		}
		raw, e := json.Marshal(observation)
		if e != nil || len(raw) > 2<<20 {
			t.Error("finite synthetic observation bound")
			return
		}
		if pty {
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_WORK_NORMAL_OBSERVATION="+string(raw))
		} else {
			fmt.Println("ANV_PODMAN_WORK_NORMAL_OBSERVATION=" + string(raw))
		}
	}()
	if shard == "legacy" {
		capabilityProof = map[string]any{"owner_cli_sha256": cliDigest, "image": image, "success": false}
		checkPodmanOwnerCapability(t, ctx, cli, profile, image, resources, capabilityProof)
	}
	for _, projected := range projectedCases {
		for _, mode := range modes {
			authorityRefusal := mode == "plan-change" || mode == "signer-change"
			name := fmt.Sprintf("%t-%s", projected, mode)
			if !t.Run(name, func(t *testing.T) {
				base, e := os.MkdirTemp("", "anv-native-podman-work-")
				if e != nil {
					t.Fatal(e)
				}
				defer func() {
					if t.Failed() || cancelShard {
						t.Log("synthetic owner/runtime directory retained:", base)
					} else if e := os.RemoveAll(base); e != nil {
						t.Error("successful synthetic fixture directory cleanup", e)
					}
				}()
				source, keys, owner, snapshot, state := filepath.Join(base, "source"), filepath.Join(base, "keys"), filepath.Join(base, "owner"), filepath.Join(base, "snapshot"), filepath.Join(base, "state")
				if os.Mkdir(source, 0700) != nil {
					t.Fatal("synthetic source")
				}
				originals := map[string][]byte{
					"go.mod":           []byte("module greeting\n\ngo 1.26\n"),
					"greeting.go":      []byte("package greeting\n\nfunc Greeting() string { return \"before\" }\n"),
					"greeting_test.go": []byte("package greeting\nimport \"testing\"\nfunc TestGreeting(t *testing.T){if Greeting()!=\"after\"{t.Fatal(\"needs edit\")}}\n"),
					"obsolete.txt":     []byte("old\n"), "empty-old.txt": {},
					"config.env": []byte("API_KEY=synthetic-project-value\n"),
				}
				for filename, data := range originals {
					if os.WriteFile(filepath.Join(source, filename), data, 0600) != nil {
						t.Fatal("source setup")
					}
				}
				key := filepath.Join(keys, "unlock.key")
				command(t, []string{cli, "vault-init", keys}, nil)
				command(t, []string{cli, "keygen", key}, nil)
				command(t, []string{cli, "--key-file", key, "migrate", source, "config.env", owner, filepath.Join(source, ".anv")}, nil)
				originals[".anv"], _ = os.ReadFile(filepath.Join(source, ".anv"))
				if len(originals[".anv"]) == 0 || !bytes.Contains(originals["config.env"], []byte("synthetic-project-value")) {
					t.Fatal("retained secret positive/inert reference fixture")
				}
				originalInfo := map[string]os.FileInfo{}
				for filename := range originals {
					info, e := os.Lstat(filepath.Join(source, filename))
					if e != nil || !info.Mode().IsRegular() {
						t.Fatal("host original metadata")
					}
					originalInfo[filename] = info
				}
				selected := []string{"go.mod", "greeting.go", "greeting_test.go", "obsolete.txt", "empty-old.txt"}
				if mode != "all-deleted" {
					selected = append(selected, ".anv")
				}
				args := []string{cli, "stage", source, snapshot}
				if projected {
					args = []string{cli, "--key-file", key, "project-stage", owner, source, snapshot}
				}
				digest := strings.TrimSpace(string(command(t, append(args, selected...), nil)))
				var baseline *stage.Snapshot
				var originalPublic []byte
				e = nil
				if projected {
					public, _ := os.ReadFile(filepath.Join(owner, "owner.pub"))
					originalPublic = append([]byte(nil), public...)
					baseline, e = stage.LoadProjected(snapshot, digest, ed25519.PublicKey(public))
				} else {
					baseline, e = stage.Load(snapshot, digest)
				}
				if e != nil {
					t.Fatal("actual owner snapshot", e)
				}
				create, remove := []string{"created_test.go", "nested/note.txt", "new-empty.txt"}, []string{"obsolete.txt", "empty-old.txt"}
				if mode == "all-deleted" {
					create, remove = []string{}, selected
				}
				rawPlan, e := baseline.NewChangePlan(create, remove)
				if e != nil {
					t.Fatal(e)
				}
				plan, e := baseline.LoadChangePlan(rawPlan, serviceDigest(rawPlan))
				if e != nil {
					t.Fatal(e)
				}
				candidates, e := baseline.ChangePaths(plan)
				if e != nil || InitRuntimeState(state) != nil {
					t.Fatal("plan/runtime state", e)
				}
				before := resources(t)
				var result podmanBatchWorkResult
				var cliPatch []byte
				ownerExit := 0
				var ownerDiagnostics bytes.Buffer
				var authorityBefore, authorityAfter string
				var signalReceipt map[string]any
				var finiteReady map[string]any
				var finiteCLIProof map[string]any
				var guestArgs []string
				probeMode := mode
				if pty {
					probeMode = "pty-" + mode
					if authorityRefusal || cancelShard {
						probeMode = "pty-full" // genuine successful guest completion before owner refusal
					}
					fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CASE_BEGIN="+name)
					fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_RUNTIME="+state)
					planPath, patchPath := filepath.Join(base, "owner-plan.json"), filepath.Join(base, "owner-review.patch")
					if os.WriteFile(planPath, rawPlan, 0600) != nil {
						t.Fatal("owner CLI plan")
					}
					ownerArgs := []string{"--runtime-state", state, "--podman-profile", profile}
					if projected {
						ownerArgs = append(ownerArgs, "project-work-changes-pty", filepath.Join(owner, "owner.pub"))
					} else {
						ownerArgs = append(ownerArgs, "work-changes-pty")
					}
					guestArgs = []string{"/work-probe", "reviewed-change", probeMode, filepath.Join(source, "config.env"), filepath.Join(owner, "vault.bin"), key}
					ownerArgs = append(ownerArgs, snapshot, digest, image, planPath, serviceDigest(rawPlan), patchPath)
					ownerArgs = append(ownerArgs, guestArgs...)
					child := exec.CommandContext(ctx, cli, ownerArgs...)
					child.Env, child.Stdin, child.Stdout, child.Stderr = env, os.Stdin, os.Stdout, &ownerDiagnostics
					child.Cancel = func() error {
						if child.Process == nil {
							return os.ErrProcessDone
						}
						return child.Process.Signal(syscall.SIGTERM)
					}
					child.WaitDelay = 10 * time.Second
					if cancelShard {
						if os.WriteFile(filepath.Join(base, "owner-control"), nil, 0600) != nil {
							t.Fatal("closed owner signal control")
						}
						signalReceipt, e = runOwnedPodmanRefusal(ctx, child, base, &ownerDiagnostics, 10*time.Second, mode)
					} else {
						e = child.Run()
					}
					if status, ok := e.(*exec.ExitError); ok {
						ownerExit = status.ExitCode()
						if mode == "stream-failure" && ownerExit == 7 {
							e = nil // verified nonzero guest status is an expected positive
						}
					}
					if cancelShard && ownerExit == 1 && ctx.Err() == nil && signalReceipt["control_action"] == mode && signalReceipt["control_accepted"] == true && signalReceipt["child_live_before_control"] == true && ((!detachShard && !hangupShard && signalReceipt["signal_dispatched"] == true && signalReceipt["child_live_before_signal"] == true) || ((detachShard || hangupShard) && signalReceipt["signal_dispatched"] == false)) && signalReceipt["joined_without_force"] == true && strings.Contains(ownerDiagnostics.String(), "returned no result; retain the selected profile/runtime state;") {
						e = nil
					} else if authorityRefusal && ownerExit == 1 && ownerDiagnostics.String() == "ANV: operation refused (invalid input, permissions, or incomplete feature)\n" && ctx.Err() == nil {
						e = nil // expected owner-authority refusal; never guest status
					} else if ptyRejectedShard && ownerExit == 1 && ctx.Err() == nil {
						e = nil // exact transaction-bound diagnostic is checked below
					} else if ownerDiagnostics.Len() != 0 {
						fmt.Fprint(os.Stderr, ownerDiagnostics.String()) // owner-only channel
						e = Err
					}
					entries, readErr := os.ReadDir(state)
					if readErr != nil || len(entries) > 132 {
						t.Fatal("owner CLI journal enumeration")
					}
					for _, entry := range entries {
						if name, ok := strings.CutSuffix(entry.Name(), ".podman-v2.000.json"); ok {
							if result.transaction != "" || !podmanTransaction("org.anv.run", name) {
								t.Fatal("owner CLI single transaction")
							}
							result.transaction = name // identity only; full loader checks below
						}
					}
					if e == nil && ptyRejectedShard {
						expected := "ANV: guard refused: Podman result policy refusal; Podman transaction " + result.transaction + " returned no result; exact cleanup completed; no reviewed files or guest status returned\n"
						if ownerDiagnostics.String() != expected || result.transaction == "" {
							t.Fatal("PTY rejected result lacked exact cleanup-only refusal")
						}
					}
					if e == nil && cancelShard {
						diagnostic := ownerDiagnostics.String()
						suffix := "; Podman transaction " + result.transaction + " returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n"
						if detachShard && !strings.Contains(diagnostic, "TTY owner requested detach") {
							t.Fatal("detach did not reach the actual input actor")
						}
						if len(diagnostic) > 8192 || strings.Count(diagnostic, "\n") != 1 || !strings.HasPrefix(diagnostic, "ANV: guard refused:") || !strings.HasSuffix(diagnostic, suffix) || signalReceipt["owner_stderr_eof"] != true {
							t.Fatal("retained diagnostic not bound to exact transaction/EOF")
						}
					}
					if e == nil && (authorityRefusal || cancelShard || ptyRejectedShard) {
						if _, se := os.Lstat(patchPath); !os.IsNotExist(se) {
							t.Fatal("owner authority refusal published a patch")
						}
						if !cancelShard && !ptyRejectedShard {
							changedPath, beforeBytes := planPath, rawPlan
							if mode == "signer-change" {
								changedPath = filepath.Join(owner, "owner.pub")
								beforeBytes = originalPublic
							}
							changedBytes, se := os.ReadFile(changedPath)
							if se != nil || bytes.Equal(changedBytes, beforeBytes) {
								t.Fatal("authority mutation nonvacuity")
							}
							authorityBefore, authorityAfter = serviceDigest(beforeBytes), serviceDigest(changedBytes)
						}
					} else if e == nil {
						cliPatch, e = os.ReadFile(patchPath)
					}
					result.code = ownerExit
				} else if finiteRejectedShard {
					finiteCLIProof = checkPodmanRejectedOwnerCLI(t, ctx, finiteOwnerCLIControl{cli: cli, profile: profile, image: image, base: base, snapshot: snapshot, digest: digest, owner: owner, source: source, key: key, mode: mode, projected: projected, env: env, plan: rawPlan})
					state = finiteCLIProof["runtime_state"].(string)
					result.transaction = finiteCLIProof["transaction"].(string)
					result.code = 1
					result.stderr = finiteCLIProof["captured_stderr"].([]byte)
				} else if finiteCLIShard {
					expected := podmanNormalExpectedTree(t, baseline.Files(), mode)
					patch, patchError := baseline.PatchChanges(plan, expected)
					if patchError != nil {
						t.Fatal("independent finite CLI expected patch", patchError)
					}
					finiteCLIProof = checkPodmanFiniteOwnerCLI(t, ctx, finiteOwnerCLIControl{cli: cli, profile: profile, image: image, base: base, snapshot: snapshot, digest: digest, owner: owner, source: source, key: key, mode: mode, projected: projected, env: env, plan: rawPlan, patch: patch, originals: originals, originalInfo: originalInfo})
					state = finiteCLIProof["runtime_state"].(string)
					result.transaction = finiteCLIProof["transaction"].(string)
					if finiteAuthorityShard {
						ownerExit = finiteCLIProof["owner_cli_exit_code"].(int)
						result.code = ownerExit
						mutation := finiteCLIProof["authority_mutation"].(map[string]any)
						authorityBefore, authorityAfter = mutation["before_sha256"].(string), mutation["after_sha256"].(string)
					} else {
						result.code = finiteCLIProof["verified_guest_exit_code"].(int)
					}
					result.out, result.stderr = finiteCLIProof["captured_stdout"].([]byte), finiteCLIProof["captured_stderr"].([]byte)
				} else if finiteCancelShard {
					var diagnostic []byte
					result.transaction, guestArgs, diagnostic, signalReceipt, finiteReady, e = runFiniteOwnerCancel(t, ctx, finiteOwnerCLIControl{cli: cli, profile: profile, image: image, base: base, snapshot: snapshot, digest: digest, owner: owner, source: source, key: key, mode: mode, projected: projected, env: env, plan: rawPlan, originals: originals}, state, candidates)
					ownerDiagnostics.Write(diagnostic)
					if status, ok := e.(*exec.ExitError); ok {
						ownerExit = status.ExitCode()
					}
					suffix := "; Podman transaction " + result.transaction + " returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported\n"
					if ownerExit == 1 && ctx.Err() == nil && signalReceipt["control_accepted"] == true && signalReceipt["child_live_before_signal"] == true && signalReceipt["signal_dispatched"] == true && signalReceipt["joined_without_force"] == true && signalReceipt["owner_stdout_eof"] == true && signalReceipt["owner_stderr_eof"] == true && finiteReady["observer_handles_closed_before_token"] == true && len(diagnostic) <= 8192 && bytes.Count(diagnostic, []byte{'\n'}) == 1 && bytes.HasPrefix(diagnostic, []byte("ANV: guard refused:")) && bytes.HasSuffix(diagnostic, []byte(suffix)) {
						e = nil
					}
					result.code = ownerExit
				} else {
					result, e = workPodmanBatch(ctx, profile, state, image, baseline.Files(), candidates, []string{"/work-probe", "reviewed-change", probeMode, filepath.Join(source, "config.env"), filepath.Join(owner, "vault.bin"), key}, nil)
				}
				row := map[string]any{"case": name, "projected": projected, "mode": mode, "transaction": result.transaction, "success": false}
				if pty || finiteCancelShard {
					row["owner_cli_exit_code"], row["owner_cli_stderr_sha256"] = ownerExit, serviceDigest(ownerDiagnostics.Bytes())
				}
				if ptyRejectedShard {
					row["owner_cli_stderr"] = append([]byte(nil), ownerDiagnostics.Bytes()...)
					row["runtime_state"] = state
				}
				if finiteCancelShard {
					row["signal_receipt"], row["finite_ready_before_control"] = signalReceipt, finiteReady
					row["owner_cli_stderr"] = append([]byte(nil), ownerDiagnostics.Bytes()...)
					row["runtime_state"], row["fixture_base"] = state, base
				}
				if finiteRejectedShard {
					row["finite_rejected_owner_cli"] = finiteCLIProof
					row["runtime_state"] = state
				}
				if finiteCLIShard {
					row["finite_owner_cli"] = finiteCLIProof
					if finiteAuthorityShard {
						row["native_arch"] = runtime.GOARCH
					}
					row["runtime_state"] = state
				}
				defer func() {
					for k, value := range map[string]any{"error": e != nil, "source_retained": false} {
						if _, exists := row[k]; !exists {
							row[k] = value
						}
					}
					rows = append(rows, row)
				}()
				if e != nil {
					if facts := PodmanWorkFailureCodes(e); facts != nil {
						row["work_failure"] = facts
					}
					t.Fatal("integrated finite Work", result.transaction, e)
				}
				want := 0
				if mode == "stream-failure" {
					want = 7
				} else if authorityRefusal || cancelShard || finiteRejectedShard || ptyRejectedShard {
					want = 1
				}
				var expectedStderr []byte
				if finiteRejectedShard {
					expectedStderr = finiteCLIProof["captured_stderr"].([]byte)
				}
				if finiteCLIShard {
					expectedStderr = []byte("ANV_REVIEWED_FINITE_STDERR\n")
					if finiteAuthorityShard {
						expectedStderr = append(expectedStderr, []byte("ANV: operation refused (invalid input, permissions, or incomplete feature)\n")...)
					}
				}
				if result.code != want || !bytes.Equal(result.stderr, expectedStderr) || !pty && !finiteCancelShard && !finiteRejectedShard && !bytes.Contains(result.out, []byte("ANV_REVIEWED_DONE\n")) || bytes.Contains(result.out, []byte("synthetic-project-value")) {
					t.Fatal("real agent/test result")
				}
				for filename, data := range originals {
					current, e := os.ReadFile(filepath.Join(source, filename))
					info, se := os.Lstat(filepath.Join(source, filename))
					before := originalInfo[filename]
					if e != nil || se != nil || !bytes.Equal(current, data) || !os.SameFile(before, info) || before.Mode() != info.Mode() || !before.ModTime().Equal(info.ModTime()) {
						t.Fatal("host original changed")
					}
				}
				if cancelShard {
					proof := checkPodmanCancelRetentionMode(t, ctx, profile, state, image, result.transaction, guestArgs, before, resources, !finiteCancelShard)
					if finiteCancelShard {
						refusal := checkPodmanCleanupOwnerCLI(t, ctx, cli, profile, state, image, result.transaction, env, false)
						if string(refusal["stderr"].([]byte)) != "ANV: guard refused: Podman recovery requires an unspent complete cleanup seal\n" {
							t.Fatal("pending CLI refusal was not the unspent-seal policy")
						}
						after := checkPodmanCancelRetentionMode(t, ctx, profile, state, image, result.transaction, guestArgs, before, resources, false)
						if !reflect.DeepEqual(after["records"], proof["records"]) {
							t.Fatal("pending CLI changed original journal")
						}
						row["cleanup_only_owner_cli_refusal"] = refusal
						row["cleanup_only_owner_cli_journal_resources_unchanged"] = true
						proof = after
					}
					for k, v := range proof {
						row[k] = v
					}
					row["signal_receipt"] = signalReceipt
					row["owner_cli_stderr"] = append([]byte(nil), ownerDiagnostics.Bytes()...)
					row["success"], row["source_retained"], row["owner_refusal"] = true, true, true
					row["exit_code"], row["exit_code_role"] = ownerExit, "owner-refusal-not-guest-status"
					if finiteCancelShard {
						if !reflect.DeepEqual(finiteReady["binding"], proof["binding"]) || finiteReady["container_id"] != proof["container_id"] || finiteReady["agent_exec_id"] != proof["agent_exec_id"] {
							t.Fatal("finite readiness changed its native transaction/exec")
						}
						row["finite_ready_before_control"] = finiteReady
						row["owner_stdout_empty"] = true
						fmt.Fprintln(os.Stderr, "ANV_PODMAN_FINITE_CASE_END="+name)
					} else {
						fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CASE_END="+name)
					}
					return
				}
				if !reflect.DeepEqual(resources(t), before) {
					t.Fatal("product cleanup did not restore exact resource sets")
				}
				if finiteCLIShard || finiteRejectedShard {
					finiteCLIProof["exact_resource_sets_restored"] = true
				}
				api, e := newPodmanAPI(ctx, profile)
				if e != nil {
					t.Fatal(e)
				}
				binding, e := makeV2Binding(ctx, api, image, result.transaction)
				api.close()
				if e != nil {
					t.Fatal(e)
				}
				journal, e := loadV2Journal(state, binding)
				if e != nil || !journal.state.work || !journal.state.sealed || !journal.state.done {
					t.Fatal("actual complete private journal", e)
				}
				row["records"] = append([][]byte(nil), journal.records...)
				journal.close()
				if finiteRejectedShard || ptyRejectedShard {
					row["success"], row["source_retained"], row["exact_resource_sets_restored"], row["cleanup_completed"], row["owner_result_refused"], row["patch_withheld"] = true, true, true, true, true, true
					row["exit_code"], row["exit_code_role"], row["guest_status_returned"] = 1, "owner-refusal-not-guest-status", false
					expectedCode := map[string]int{"rejected-125": 125, "rejected-130": 130, "rejected-255": 255}[mode]
					row["expected_rejected_exit_code"] = expectedCode
					if ptyRejectedShard {
						row["live_terminal_bytes_already_streamed"] = true
						fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CASE_END="+name)
					}
					return
				}
				if authorityRefusal {
					row["success"], row["source_retained"], row["exact_resource_sets_restored"] = true, true, true
					row["owner_authority_refused"], row["patch_withheld"] = true, true
					row["authority_before_sha256"], row["authority_after_sha256"] = authorityBefore, authorityAfter
					row["exit_code"], row["exit_code_role"] = ownerExit, "owner-refusal-not-guest-status"
					if pty {
						fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CASE_END="+name)
					}
					return
				}
				expected := podmanNormalExpectedTree(t, baseline.Files(), mode)
				if !pty && !finiteCLIShard && (!reflect.DeepEqual(expected, result.files) || mode == "noop" && len(result.files) != len(selected)) {
					t.Fatal("exact intended create/edit/delete tree")
				}
				patch, e := baseline.PatchChanges(plan, expected)
				if e != nil {
					t.Fatal("owner patch validation", e)
				}
				if pty {
					if !bytes.Equal(cliPatch, patch) {
						t.Fatal("actual owner CLI patch differs from the independent intended tree")
					}
					patch = cliPatch
				}
				applied, hooks := filepath.Join(base, "applied"), filepath.Join(base, "hooks")
				if os.Mkdir(applied, 0700) != nil || os.Mkdir(hooks, 0700) != nil {
					t.Fatal("separate apply directories")
				}
				for filename, data := range baseline.Files() {
					if os.WriteFile(filepath.Join(applied, filename), data, 0600) != nil {
						t.Fatal("separate original copy")
					}
				}
				git := []string{"git", "-c", "core.hooksPath=" + hooks, "-C", applied}
				command(t, append(append([]string{}, git...), "init", "--template=", "-q"), nil)
				if len(patch) != 0 {
					command(t, append(append([]string{}, git...), "apply", "--check", "-"), patch)
					command(t, append(append([]string{}, git...), "apply", "-"), patch)
				}
				actual := map[string][]byte{}
				if filepath.WalkDir(applied, func(path string, entry os.DirEntry, e error) error {
					if e != nil {
						return e
					}
					if path == filepath.Join(applied, ".git") {
						return filepath.SkipDir
					}
					if !entry.IsDir() {
						relative, _ := filepath.Rel(applied, path)
						actual[filepath.ToSlash(relative)], e = os.ReadFile(path)
					}
					return e
				}) != nil || !reflect.DeepEqual(actual, expected) {
					t.Fatal("exact separate Git tree")
				}

				row["success"], row["source_retained"], row["exact_resource_sets_restored"], row["manual_patch_tree_verified"] = true, true, true, true
				row["patch_sha256"], row["stdout_sha256"], row["exit_code"] = serviceDigest(patch), serviceDigest(result.out), result.code
				if pty {
					delete(row, "stdout_sha256")
					row["returned_stdout_sha256"] = serviceDigest(result.out)
					row["stdout_capture"] = "external-owned-terminal-transcript"
					fmt.Fprintln(os.Stderr, "ANV_PODMAN_PTY_CASE_END="+name)
				}
			}) {
				// Preserve the failed owner/profile before starting another Work
				// transaction. All expected cases remain mandatory for success.
				t.FailNow()
			}
		}
	}
	if !needRecovery {
		return
	}
	for _, ownerCLI := range []bool{false, true} {
		mode := "internal-child"
		if ownerCLI {
			mode = "canonical-owner-cli"
		}
		if !t.Run("unspent-seal-source-free-recovery-"+mode, func(t *testing.T) {
			before := resources(t)
			base, e := os.MkdirTemp("", "anv-native-podman-recovery-")
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if t.Failed() {
					t.Log("failed source-free recovery directory retained:", base)
				} else if e := os.RemoveAll(base); e != nil {
					t.Error("successful recovery fixture directory cleanup", e)
				}
			}()
			state := filepath.Join(base, "state")
			if InitRuntimeState(state) != nil {
				t.Fatal("source-free recovery state")
			}
			api, e := newPodmanAPI(ctx, profile)
			if e != nil {
				t.Fatal(e)
			}
			defer api.close()
			token := make([]byte, 16)
			if _, e := rand.Read(token); e != nil {
				t.Fatal(e)
			}
			tx := hex.EncodeToString(token)
			g, e := newWorkPodman(ctx, api, image, tx, state)
			if e != nil {
				t.Fatal(e)
			}
			defer g.close()
			if g.create(ctx) != nil || g.transition(ctx, podmanContainerStart) != nil || g.transition(ctx, podmanContainerPause) != nil {
				t.Fatal("actual source-free known normal prefix")
			}
			originalData := g.owned.data
			if info, e := originalData.Stat(); e != nil || !info.IsDir() {
				t.Fatal("original live data-handle positive control", e)
			}
			capsule, e := g.sealWorkCleanup(ctx)
			if e != nil {
				t.Fatal("original joined owner seal", e)
			}
			var probe [1]byte
			if _, e := originalData.Read(probe[:]); !errors.Is(e, os.ErrClosed) {
				t.Fatal("original data capability survived cleanup handover", e)
			}
			if _, e := g.execFinite(ctx, []string{"/bin/sleep", "0"}, nil); e == nil {
				t.Fatal("sealed original owner resumed Work")
			}
			sealedRecords := append([][]byte(nil), capsule.journal.records...)
			binding := capsule.binding
			proof := map[string]any{"mode": mode, "transaction": tx, "source_free": true, "sealed_records": sealedRecords}
			if ownerCLI {
				present := resources(t)
				proof["active_lease_refusal"] = checkPodmanCleanupOwnerCLI(t, ctx, cli, profile, state, image, tx, env, false)
				if capsule.current(ctx, true) != nil || !reflect.DeepEqual(capsule.journal.records, sealedRecords) || !reflect.DeepEqual(resources(t), present) {
					t.Fatal("active lease CLI changed original sealed authority/resources")
				}
				container, err := observePodmanContainer(ctx, api, binding, capsule.cid)
				if err != nil || container.presence != podmanPresent || container.state != "paused" {
					t.Fatal("active lease CLI changed original paused state")
				}
				proof["active_lease_records_resources_unchanged"] = true
			}
			if e := capsule.close(); e != nil {
				t.Fatal("original joined owner seal and handle closure", e)
			}
			if ownerCLI {
				proof["owner_cli_success"] = checkPodmanCleanupOwnerCLI(t, ctx, cli, profile, state, image, tx, env, true)
			} else {
				// A new process has no original Work data/pidfd/parent handles. Only
				// the explicit unspent cleanup grant and fresh native checks are used.
				executable, e := os.Executable()
				if e != nil {
					t.Fatal(e)
				}
				child := exec.CommandContext(ctx, executable, "-test.run=^TestPodmanWorkRecoverChildNative$", "-test.count=1", "-test.v")
				child.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "ANV_PODMAN_SERVICE_PROFILE=" + profile, "ANV_PODMAN_WORK_IMAGE=" + image, "ANV_PODMAN_WORK_RECOVER_STATE=" + state, "ANV_PODMAN_WORK_RECOVER_TX=" + tx}
				output, e := child.CombinedOutput()
				if e != nil || !bytes.Contains(output, []byte("--- PASS: TestPodmanWorkRecoverChildNative (")) || bytes.Contains(output, []byte("--- SKIP:")) {
					t.Fatalf("fresh process cleanup-only recovery: %v %s", e, output)
				}
			}
			completed, err := loadV2Journal(state, binding)
			if err != nil || !completed.state.done || !completed.state.sealed || !completed.current() {
				t.Fatal("recovery CLI complete original journal", err)
			}
			doneRecords := append([][]byte(nil), completed.records...)
			completed.close() // replay must test spent authority, not our observation lease
			proof["done_records"] = doneRecords
			if ownerCLI {
				replay := checkPodmanCleanupOwnerCLI(t, ctx, cli, profile, state, image, tx, env, false)
				if string(replay["stderr"].([]byte)) != "ANV: guard refused: Podman recovery requires an unspent complete cleanup seal\n" {
					t.Fatal("spent CLI refusal was not the unspent-seal policy")
				}
				proof["spent_refusal"] = replay
			}
			if recoverPodmanWorkCleanup(ctx, profile, state, image, tx) == nil || !reflect.DeepEqual(resources(t), before) {
				t.Fatal("done prefix was replayed as mutation authority or resource sets changed")
			}
			after, err := loadV2Journal(state, binding)
			if err != nil || !after.current() || !after.state.done || !reflect.DeepEqual(after.records, doneRecords) {
				t.Fatal("spent replay changed original done journal", err)
			}
			after.close()
			proof["done_records_resources_unchanged"], proof["success"] = true, true
			recoveryCases = append(recoveryCases, proof)
		}) {
			t.FailNow()
		}
	}
	recovery = len(recoveryCases) == 2
}

func TestPodmanWorkRecoverChildNative(t *testing.T) {
	tx := os.Getenv("ANV_PODMAN_WORK_RECOVER_TX")
	if tx == "" {
		t.Skip("separate source-free cleanup-only process fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if e := recoverPodmanWorkCleanup(ctx, os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_WORK_RECOVER_STATE"), os.Getenv("ANV_PODMAN_WORK_IMAGE"), tx); e != nil {
		t.Fatal("fresh exact unspent cleanup grant refused", e)
	}
}

func TestPodmanCandidateFailureKeepsOriginalFailAction(t *testing.T) {
	ctx := context.Background()
	var absent *journaledPodman
	if _, err := absent.collectWorkCandidates(ctx, nil); !errors.Is(err, Err) || PodmanWorkFailureCodes(err) == nil || PodmanWorkFailureCodes(err).Fence != "receiver" {
		t.Fatal("nil collector refusal changed")
	}
	cancelled := 0
	provider := &journaledPodman{cancel: func() { cancelled++ }}
	files, err := provider.collectWorkCandidates(ctx, []string{"public.txt"})
	facts := PodmanWorkFailureCodes(err)
	if files != nil || err.Error() != Err.Error() || !errors.Is(err, Err) || facts == nil || facts.Fence != "pre-current" || facts.Context != "active" || !provider.failed || cancelled != 1 {
		t.Fatal("pre-current refusal did not preserve exactly one fail action")
	}
	result, err := workPodmanBatch(ctx, "", "", "", nil, nil, nil, nil)
	if err.Error() != Err.Error() || result.transaction != "" || PodmanWorkFailureCodes(err) == nil || PodmanWorkFailureCodes(err).Phase != "admission" {
		t.Fatal("admission allocated or changed refusal")
	}
}
