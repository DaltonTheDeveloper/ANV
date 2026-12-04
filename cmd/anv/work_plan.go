package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

const workPlanKind = "anv-offline-reviewed-work-1"
const onlineWorkPlanKind = "anv-online-reviewed-work-1"
const onlinePTYWorkPlanKind = "anv-online-interactive-reviewed-work-1"
const workPlanLimit = 65536

// This public file records owner intent, never cached execution authority. The
// caller must retain its digest separately and keep it outside the agent.
type ownerWorkPlan struct {
	Version int      `json:"version"`
	Kind    string   `json:"kind"`
	Args    []string `json:"args"`
}

type workPlanRunner func(context.Context, []string, io.Reader, io.Writer) error

func canonicalWorkDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, e := hex.DecodeString(value)
	return e == nil
}

func ownerWorkPath(value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) || !filepath.IsAbs(value) {
		return false
	}
	if runtime.GOOS == "windows" {
		// Plain native drive paths only; no UNC/device spelling that could
		// contact a remote server or reinterpret a plan as a device path.
		volume := filepath.VolumeName(value)
		return len(volume) == 2 && volume[1] == ':' && ((volume[0] >= 'a' && volume[0] <= 'z') || (volume[0] >= 'A' && volume[0] <= 'Z'))
	}
	return true
}

func validOwnerWorkArgs(args []string) bool {
	if len(args) > 0 && args[0] == "remote-work" {
		return validRemoteWorkArgs(args)
	}
	if len(args) == 0 || len(args) > 141 {
		return false
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
			return false
		}
	}
	state, profile := false, false
	for len(args) > 0 && (args[0] == "--runtime-state" || args[0] == "--podman-profile") {
		if len(args) < 2 || !ownerWorkPath(args[1]) {
			return false
		}
		if args[0] == "--runtime-state" {
			if state {
				return false
			}
			state = true
		} else {
			if profile {
				return false
			}
			profile = true
		}
		args = args[2:]
	}
	if profile && !state || len(args) == 0 || !isWorkChanges(args[0]) {
		return false
	}
	offset := 1
	if strings.HasPrefix(args[0], "project-") {
		offset++
		if len(args) < offset || !ownerWorkPath(args[1]) {
			return false
		}
	}
	if len(args) < offset+7 {
		return false
	}
	for _, i := range []int{offset, offset + 3, offset + 5} {
		if !ownerWorkPath(args[i]) {
			return false
		}
	}
	if !canonicalWorkDigest(args[offset+1]) || !canonicalWorkDigest(args[offset+4]) || !strings.HasPrefix(args[offset+2], "sha256:") || !canonicalWorkDigest(strings.TrimPrefix(args[offset+2], "sha256:")) {
		return false
	}
	program := args[offset+6:]
	if len(program) == 0 || len(program) > 128 || !strings.HasPrefix(program[0], "/") {
		return false
	}
	total := 0
	for _, arg := range program {
		total += len(arg)
	}
	return total <= 16384
}

// Online plans name only the existing pinned remote agent command. Saving this
// public intent opens no profile, credential, project or network connection.
func validOnlineOwnerWorkArgs(args []string) bool {
	return validRemoteAgentOwnerWorkArgs(args, "agent-work", "project-work-changes")
}

// Interactive intent has its own domain and requires both explicit terminal
// commands. A finite plan cannot acquire terminal authority by changing its args.
func validOnlinePTYOwnerWorkArgs(args []string) bool {
	return validRemoteAgentOwnerWorkArgs(args, "agent-work-pty", "project-work-changes-pty")
}

func validRemoteAgentOwnerWorkArgs(args []string, agentCommand, changeCommand string) bool {
	if len(args) != 14 || args[0] != "--remote-worker" || args[3] != agentCommand || args[6] != changeCommand {
		return false
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
			return false
		}
	}
	for _, index := range []int{1, 4, 7, 8, 11, 13} {
		if !ownerWorkPath(args[index]) || filepath.Clean(args[index]) != args[index] {
			return false
		}
	}
	for _, index := range []int{2, 5, 9, 12} {
		if !canonicalWorkDigest(args[index]) {
			return false
		}
	}
	return strings.HasPrefix(args[10], "sha256:") && canonicalWorkDigest(strings.TrimPrefix(args[10], "sha256:"))
}

func encodeOwnerWorkPlan(args []string) ([]byte, error) {
	var kind string
	switch {
	case validOwnerWorkArgs(args):
		kind = workPlanKind
	case validOnlineOwnerWorkArgs(args):
		kind = onlineWorkPlanKind
	case validOnlinePTYOwnerWorkArgs(args):
		kind = onlinePTYWorkPlanKind
	default:
		return nil, stage.Err
	}
	plan := ownerWorkPlan{1, kind, append([]string(nil), args...)}
	raw, e := json.Marshal(plan)
	if e != nil || len(raw) > workPlanLimit {
		return nil, stage.Err
	}
	return raw, nil
}

func decodeOwnerWorkPlan(raw []byte, expected string) (ownerWorkPlan, error) {
	var plan ownerWorkPlan
	if len(raw) == 0 || len(raw) > workPlanLimit || !canonicalWorkDigest(expected) {
		return plan, stage.Err
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != expected {
		return plan, stage.Err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&plan) != nil || plan.Version != 1 {
		return ownerWorkPlan{}, stage.Err
	}
	if (plan.Kind != workPlanKind || !validOwnerWorkArgs(plan.Args)) && (plan.Kind != onlineWorkPlanKind || !validOnlineOwnerWorkArgs(plan.Args)) &&
		(plan.Kind != onlinePTYWorkPlanKind || !validOnlinePTYOwnerWorkArgs(plan.Args)) {
		return ownerWorkPlan{}, stage.Err
	}
	canonical, e := json.Marshal(plan)
	if e != nil || !bytes.Equal(raw, canonical) {
		return ownerWorkPlan{}, stage.Err
	}
	return plan, nil
}

func readOwnerWorkPlan(name string) ([]byte, error) {
	f, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return nil, stage.Err
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > workPlanLimit || !securefs.SingleLink(f) {
		_ = f.Close()
		return nil, stage.Err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, workPlanLimit+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) > workPlanLimit || int64(len(raw)) != info.Size() {
		return nil, stage.Err
	}
	return raw, nil
}

func runOwnerWorkPlan(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	return runOwnerWorkPlanUsing(ctx, args, in, out, run)
}

// The private runner seam is only for tests. Production always re-enters run,
// which performs the original current platform/authority/guard/cleanup checks.
func runOwnerWorkPlanUsing(ctx context.Context, args []string, in io.Reader, out io.Writer, execute workPlanRunner) error {
	if ctx.Err() != nil || len(args) < 3 || !ownerWorkPath(args[1]) {
		return stage.Err
	}
	if args[0] == "work-plan" {
		raw, e := encodeOwnerWorkPlan(args[2:])
		if e != nil {
			return e
		}
		if e = writeNew(args[1], raw); e != nil {
			return e
		}
		hash := sha256.Sum256(raw)
		_, e = fmt.Fprintln(out, hex.EncodeToString(hash[:]))
		return e
	}
	if (args[0] != "work-run" && args[0] != "work-plan-check") || len(args) != 3 || execute == nil {
		return stage.Err
	}
	raw, e := readOwnerWorkPlan(args[1])
	if e != nil {
		return e
	}
	plan, e := decodeOwnerWorkPlan(raw, args[2])
	if e != nil || ctx.Err() != nil {
		return stage.Err
	}
	if args[0] == "work-plan-check" {
		return checkOwnerWorkPlan(ctx, plan, out)
	}
	return execute(ctx, plan.Args, in, out)
}

const ownerWorkPlanCheckMessage = "initial public work inputs verified; runtime, image, platform capabilities and terminal not checked; no paths reserved; execution repeats all checks\n"

// Reuse the execution path's current public-input preflight, stopping at its
// closed adapter boundary. This callback cannot submit source to a provider,
// return a workspace result or reach patch publication. Success is not cached
// authority and does not certify a backend or the saved runtime/profile paths.
func checkOwnerWorkPlan(ctx context.Context, plan ownerWorkPlan, out io.Writer) error {
	if plan.Kind != workPlanKind {
		return stage.Err // Online checking is not an authentication or capability grant.
	}
	args := plan.Args
	if len(args) > 0 && args[0] == "remote-work" {
		args = args[3:]
	}
	for len(args) > 0 && (args[0] == "--runtime-state" || args[0] == "--podman-profile") {
		args = args[2:] // decodeOwnerWorkPlan has validated exact selector grammar
	}
	checked := errors.New("owner work public preflight boundary")
	e := runWorkChangesUsing(ctx, args, nil, io.Discard, "", func(preflight context.Context, _ string, _ string, _ map[string][]byte, _ []string, _ []string, _ io.Reader, _ io.Writer, _ bool) (map[string][]byte, *int, error) {
		if e := preflight.Err(); e != nil {
			return nil, nil, e
		}
		return nil, nil, checked
	})
	if e != checked {
		if e == nil {
			return stage.Err
		}
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	n, e := io.WriteString(out, ownerWorkPlanCheckMessage)
	if e == nil && n != len(ownerWorkPlanCheckMessage) {
		return io.ErrShortWrite
	}
	return e
}
