package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPodmanRejectedTerminalRequiresPrivateOriginalWitness(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, code := range []int{125, 130, 255} {
		r := podmanExecResult{id: id, candidate: id, code: code, terminal: true, wire: podmanExecWire{Status: 101, ContentType: "tcp", Upgrade: "application/vnd.docker.multiplexed-stream", Connection: "Upgrade"}}
		e := podmanClosedFailure(&podmanRejectedTerminal{id: id, code: code}, "finite exec reviewed status range")
		if !rejectedPodmanTerminal(r, e) {
			t.Fatal("private known terminal witness refused", code)
		}
		for _, mode := range []string{"ordinary-error", "unknown", "cancelled", "deadline", "id", "candidate", "not-terminal", "accepted-range", "oversize-code", "wire"} {
			t.Run(mode, func(t *testing.T) {
				bad, cause := r, e
				switch mode {
				case "ordinary-error":
					cause = Err
				case "unknown":
					cause = errors.Join(e, errPodmanMutationUnknown)
				case "cancelled":
					cause = errors.Join(e, context.Canceled)
				case "deadline":
					cause = errors.Join(e, context.DeadlineExceeded)
				case "id":
					bad.id = strings.Repeat("b", 64)
				case "candidate":
					bad.candidate = ""
				case "not-terminal":
					bad.terminal = false
				case "accepted-range":
					bad.code = 124
				case "oversize-code":
					bad.code = 256
				case "wire":
					bad.wire.Status = 200
				}
				if rejectedPodmanTerminal(bad, cause) {
					t.Fatal("unqualified status became a cleanup witness", mode)
				}
			})
		}
	}
}

func TestPodmanCompletedRefusalRemainsNoResult(t *testing.T) {
	tx := strings.Repeat("a", 32)
	for _, completed := range []bool{false, true} {
		r := &PodmanWorkRefusal{Transaction: tx, cause: Err, cleanupCompleted: completed}
		if !errors.Is(r, Err) || r.CleanupCompleted() != completed || strings.Contains(r.Error(), "reviewed patch exported") {
			t.Fatal("refusal became a result", r)
		}
		if completed {
			if !strings.Contains(r.Error(), "exact cleanup completed") || strings.Contains(r.Error(), "resources may remain") {
				t.Fatal("completed cleanup wording", r)
			}
		} else if !strings.Contains(r.Error(), "resources may remain") {
			t.Fatal("unresolved retention lost", r)
		}
	}
	var absent *PodmanWorkRefusal
	if absent.CleanupCompleted() {
		t.Fatal("nil refusal gained cleanup proof")
	}
}

func TestPodmanTTYRejectedTerminalRequiresPrivateMode(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, code := range []int{125, 130, 255} {
		r := podmanExecResult{id: id, candidate: id, code: code, terminal: true, wire: podmanExecWire{Status: 101, ContentType: "tcp", Upgrade: "application/vnd.docker.raw-stream", Connection: "Upgrade"}}
		policy := &podmanRejectedTerminal{id: id, code: code, tty: true}
		if !rejectedPodmanTTYTerminal(r, podmanStageFailure(policy, "TTY terminal exit-code bound", nil)) || rejectedPodmanTerminal(r, policy) {
			t.Fatal("private terminal modes mixed", code)
		}
		for _, mode := range []string{"ordinary", "unknown", "cancel", "deadline", "finite-witness", "finite-wire", "finite-both", "id", "candidate", "terminal", "accepted-range", "large-code", "wire-status", "wire-type", "wire-connection", "buffered-out", "buffered-stderr"} {
			t.Run(mode, func(t *testing.T) {
				bad, witness := r, *policy
				var err error = &witness
				switch mode {
				case "ordinary":
					err = Err
				case "unknown":
					err = errors.Join(err, errPodmanMutationUnknown)
				case "cancel":
					err = errors.Join(err, context.Canceled)
				case "deadline":
					err = errors.Join(err, context.DeadlineExceeded)
				case "finite-witness":
					witness.tty = false
				case "finite-wire":
					bad.wire.Upgrade = "application/vnd.docker.multiplexed-stream"
				case "finite-both":
					witness.tty, bad.wire.Upgrade = false, "application/vnd.docker.multiplexed-stream"
				case "id":
					witness.id = strings.Repeat("b", 64)
				case "candidate":
					bad.candidate = ""
				case "terminal":
					bad.terminal = false
				case "accepted-range":
					bad.code = 124
				case "large-code":
					bad.code = 256
				case "wire-status":
					bad.wire.Status = 200
				case "wire-type":
					bad.wire.ContentType = "text/plain"
				case "wire-connection":
					bad.wire.Connection = "close"
				case "buffered-out":
					bad.out = []byte("synthetic")
				case "buffered-stderr":
					bad.stderr = []byte("synthetic")
				}
				if rejectedPodmanTTYTerminal(bad, err) {
					t.Fatal("incomplete/cross-mode witness granted TTY cleanup", mode)
				}
			})
		}
	}
}
