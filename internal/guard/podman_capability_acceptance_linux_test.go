//go:build linux

package guard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type capabilityCapture struct {
	buffer bytes.Buffer
	failed bool
}

func (c *capabilityCapture) Len() int      { return c.buffer.Len() }
func (c *capabilityCapture) Bytes() []byte { return c.buffer.Bytes() }

func (c *capabilityCapture) Write(b []byte) (int, error) {
	if len(b) > 8192-c.Len() {
		c.failed = true
		return 0, Err
	}
	return c.buffer.Write(b)
}

func TestPodmanCapabilityCaptureBounds(t *testing.T) {
	var captured capabilityCapture
	if _, ok := any(&captured).(io.ReaderFrom); ok {
		t.Fatal("capture exposed a ReaderFrom bypass")
	}
	if _, e := io.Copy(&captured, struct{ io.Reader }{bytes.NewReader(make([]byte, 8193))}); e == nil || !captured.failed || captured.Len() > 8192 {
		t.Fatal("capability capture bypassed bound", e, captured.Len())
	}
	var exact capabilityCapture
	if n, e := io.Copy(&exact, struct{ io.Reader }{bytes.NewReader(make([]byte, 8192))}); e != nil || n != 8192 || exact.failed || exact.Len() != 8192 {
		t.Fatal("exact capture boundary", n, e)
	}
}

// Called only by the legacy native Work shard before any project/key/vault
// setup. Failure retains this separate private fixture and its runtime state.
func checkPodmanOwnerCapability(t *testing.T, ctx context.Context, cli, profile, image string, resources func(*testing.T) map[string][]string, proof map[string]any) {
	t.Helper()
	base, e := os.MkdirTemp("", "anv-source-free-capability-")
	if e != nil {
		t.Fatal(e)
	}
	proof["runtime_state"] = filepath.Join(base, "state")
	state := proof["runtime_state"].(string)
	proof["success"] = false
	defer func() {
		if t.Failed() || proof["success"] != true {
			t.Log("source-free capability state retained:", base)
		} else if e := os.RemoveAll(base); e != nil {
			t.Error("source-free capability fixture cleanup", e)
		}
	}()
	in, held, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	closeInputs := func() error {
		var result error
		if in != nil {
			result = errors.Join(result, in.Close())
			in = nil
		}
		if held != nil {
			result = errors.Join(result, held.Close())
			held = nil
		}
		return result
	}
	defer func() {
		if e := closeInputs(); e != nil {
			t.Error("capability input close", e)
		}
	}()
	before := resources(t)
	commands := []map[string]any{}
	run := func(args []string, expected int) {
		t.Helper()
		child := exec.CommandContext(ctx, cli, args...)
		var stdout, stderr capabilityCapture
		child.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
		child.Stdin, child.Stdout, child.Stderr = in, &stdout, &stderr
		// Default WaitDelay0 requires genuine child/output-copier completion.
		e := child.Run()
		code := 0
		if e != nil {
			if exit, ok := e.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				code = -1
			}
		}
		commands = append(commands, map[string]any{"argv": append([]string{cli}, args...), "exit_code": code, "expected_exit_code": expected, "stdout": append([]byte{}, stdout.Bytes()...), "stderr": append([]byte{}, stderr.Bytes()...), "stdout_sha256": serviceDigest(stdout.Bytes()), "stderr_sha256": serviceDigest(stderr.Bytes())})
		proof["commands"] = commands
		if ctx.Err() != nil || code != expected || stdout.failed || stderr.failed || stdout.Len()+stderr.Len() > 8192 {
			t.Fatal("source-free owner capability command", code, e)
		}
		if expected == 1 {
			if stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatal("capability negative result channel")
			}
		} else if stderr.Len() != 0 {
			t.Fatal("capability positive stderr")
		}
	}
	args := []string{"--runtime-state", state, "--podman-profile", profile, "backend-check-changes", image}
	run(args, 1)
	if _, e := os.Lstat(state); !os.IsNotExist(e) || !reflect.DeepEqual(resources(t), before) {
		t.Fatal("uninitialized capability created state/resources")
	}
	proof["uninitialized_state_refused"] = true
	run([]string{"runtime-init", state}, 0)
	run(args, 0)
	if string(commands[2]["stdout"].([]byte)) != "native Linux Podman reviewed workspace capability/cleanup check passed; synthetic data only; full backend qualification incomplete\n" {
		t.Fatal("capability status line")
	}
	if !reflect.DeepEqual(resources(t), before) {
		t.Fatal("capability exact resource sets not restored")
	}
	entries, e := os.ReadDir(state)
	if e != nil || len(entries) > 132 {
		t.Fatal("capability state inventory")
	}
	tx := ""
	for _, entry := range entries {
		if name, ok := strings.CutSuffix(entry.Name(), ".podman-v2.000.json"); ok {
			if tx != "" || !podmanTransaction("org.anv.run", name) {
				t.Fatal("capability transaction identity")
			}
			tx = name
		}
	}
	if tx == "" {
		t.Fatal("capability journal missing")
	}
	var api *podmanAPI
	var journal *v2Journal
	closeObservers := func() error {
		var result error
		if journal != nil {
			journal.closed = true
			if journal.lease != nil {
				result = errors.Join(result, journal.lease.Close())
				journal.lease = nil
			}
			if journal.base != nil {
				if journal.base.lease != nil {
					result = errors.Join(result, journal.base.lease.Close())
					journal.base.lease = nil
				}
				if journal.base.root != nil {
					result = errors.Join(result, journal.base.root.Close())
					journal.base.root = nil
				}
			}
			journal = nil
		}
		if api != nil {
			result = errors.Join(result, api.provision.root.Close())
			api = nil
		}
		return result
	}
	defer func() {
		if e := closeObservers(); e != nil {
			t.Error("capability observer close", e)
		}
	}()
	api, e = newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal("capability original service binding", e)
	}
	binding, e := makeV2Binding(ctx, api, image, tx)
	if e != nil {
		t.Fatal(e)
	}
	journal, e = loadV2Journal(state, binding)
	if e != nil {
		t.Fatal("capability complete original journal", e)
	}
	if !journal.state.work || !journal.state.sealed || !journal.state.done || journal.state.pending != "" {
		t.Fatal("capability incomplete normal cleanup")
	}
	proof["records"] = append([][]byte(nil), journal.records...)
	proof["binding"], proof["transaction"] = binding, tx
	if e := closeObservers(); e != nil {
		t.Fatal("capability observer close", e)
	}
	if e := closeInputs(); e != nil {
		t.Fatal("capability input close", e)
	}
	proof["classification"] = "ACTUAL_NATIVE_PODMAN_SOURCE_FREE_OWNER_CAPABILITY_ONLY"
	proof["source_free_before_project_setup"], proof["owner_stdin_writer_held_open"], proof["real_output_eof_and_process_join"] = true, true, true
	proof["exact_resource_sets_restored"], proof["complete_done_journal"], proof["observer_handles_closed"] = true, true, true
	proof["fixed_guest_argv"] = []string{"/bin/sleep", "0"}
	proof["seed_file_sha256"] = serviceDigest([]byte("ANV reviewed workspace capability control\n"))
	proof["success"] = true
}
