package remotework

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

type failureCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *failureCloseConn) Close() error { c.closes.Add(1); return nil }

func TestRemoteWorkerFailureRecordClosedAndNoNewErrorMembership(t *testing.T) {
	cause := &guard.OnlineRefusal{Transaction: "private-transaction", Phase: "agent-exec", Detail: "capability-exit"}
	err := workerFailureAt("source-free-capability", fmt.Errorf("private cause: %w", cause))
	if err.Error() != Err.Error() || !errors.Is(err, Err) || errors.Is(err, guard.Err) {
		t.Fatal("worker refusal text/membership changed")
	}
	var retained *guard.OnlineRefusal
	if errors.As(err, &retained) {
		t.Fatal("discarded guard cause regained error-chain membership")
	}
	record := WorkerFailureRecord(err)
	facts := parseWorkerFailureChunk(append(append([]byte(nil), record...), []byte("ANV: "+err.Error()+"\n")...))
	if len(record) > 512 || facts == nil || facts.Stage != "source-free-capability" || facts.GuardPhase != "agent-exec" || facts.GuardDetail != "capability-exit" || bytes.Contains(record, []byte("private")) {
		t.Fatal("closed worker record unavailable or private")
	}
	unknown := WorkerFailureRecord(workerFailureAt("private-stage", &guard.OnlineRefusal{Phase: "private-phase", Detail: "private-detail"}))
	if bytes.Contains(unknown, []byte("private")) || parseWorkerFailureChunk(unknown) == nil || WorkerFailureRecord(errors.New("private")) != nil || WorkerFailureRecord(nil) != nil {
		t.Fatal("unknown error escaped closed diagnostic")
	}
	for _, invalid := range [][]byte{
		record[:len(record)-1], append([]byte("private\n"), record...),
		bytes.Replace(record, []byte(`"stage":`), []byte(`"stage":"private","stage":`), 1),
		bytes.Replace(record, []byte(`"stage":`), []byte(`"raw":"sk-private","stage":`), 1),
		bytes.Replace(record, []byte(`"guard_detail":"capability-exit"`), []byte(`"guard_detail":"private"`), 1),
		bytes.Replace(record, []byte(`{`), []byte(`{ `), 1), []byte(strings.Repeat("x", 513) + "\n"),
	} {
		if parseWorkerFailureChunk(invalid) != nil {
			t.Fatal("noncanonical/private/partial worker record accepted")
		}
	}
}

func TestRemoteAgentStderrRejectsBeforeBoundedFirstChunkObservation(t *testing.T) {
	record := WorkerFailureRecord(workerFailureAt("source-free-capability", &guard.OnlineRefusal{Phase: "agent-exec", Detail: "capability-stderr"}))
	for _, mode := range []string{"complete", "partial", "private"} {
		t.Run(mode, func(t *testing.T) {
			conn := &failureCloseConn{}
			var seen atomic.Bool
			var facts atomic.Pointer[WorkerFailureFacts]
			w := agentRejectSSHStderr{conn: conn, seen: &seen, worker: &facts}
			if n, e := w.Write(nil); n != 0 || e != nil || seen.Load() || conn.closes.Load() != 0 {
				t.Fatal("empty write changed original rejection predicate")
			}
			first := record
			if mode == "partial" {
				first = record[:len(record)/2]
			}
			if mode == "private" {
				first = []byte("sk-private raw cause")
			}
			if n, e := w.Write(first); n != 0 || !errors.Is(e, Err) || !seen.Load() || conn.closes.Load() != 1 || (facts.Load() != nil) != (mode == "complete") {
				t.Fatal("nonempty stderr not rejected/closed or observation wrong")
			}
			if mode != "complete" {
				_, _ = w.Write(record)
				if facts.Load() != nil || conn.closes.Load() != 2 {
					t.Fatal("later stderr accumulated or became diagnostic authority")
				}
			}
		})
	}
}

func TestRemoteFiniteFailureCodesBoundedAndLegacyBytesUnchanged(t *testing.T) {
	legacy := WorkerFailureRecord(Err)
	expected := "ANV_REMOTE_WORKER_FAILURE {\"kind\":\"anv-remote-worker-failure-1\",\"stage\":\"unavailable\",\"guard_phase\":\"unavailable\",\"guard_detail\":\"unavailable\"}\n"
	if string(legacy) != expected {
		t.Fatal("legacy diagnostic bytes changed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cause := errors.New("synthetic-private-cause")
	refusal := workerFailureContextAt("capability-work", cause, ctx).(*workerFailure)
	refusal.facts.Podman = &guard.PodmanWorkFailureFacts{Phase: "frozen-candidates", Fence: "post-native", Context: "deadline", ElapsedMS: 86400000, PhaseMS: 86400000, RemainingMS: 0}
	record := WorkerFailureRecord(refusal)
	facts := ObserveWorkerFailureChunk(record)
	if facts == nil || len(record) > 512 || facts.Stage != "capability-work" || facts.Context != "active" || facts.Podman == nil || facts.Podman.Context != "deadline" || bytes.Contains(record, []byte("private")) || errors.Is(refusal, cause) || refusal.Error() != Err.Error() {
		t.Fatal("finite observation changed refusal or leaked cause")
	}
	for _, invalid := range [][]byte{
		bytes.Replace(record, []byte(`"context":"active"`), []byte(`"context":"private"`), 1),
		bytes.Replace(record, []byte(`"phase_ms":86400000`), []byte(`"phase_ms":86400001`), 1),
		bytes.Replace(record, []byte(`"fence":"post-native"`), []byte(`"fence":"private"`), 1),
		bytes.Replace(record, []byte(`"phase_ms":86400000`), []byte(`"phase_ms":true`), 1),
	} {
		if ObserveWorkerFailureChunk(invalid) != nil {
			t.Fatal("invalid/private facts accepted")
		}
	}
	cancel()
	lower := workerFailureContextAt("result-currentness", nil, ctx)
	outer := workerFailureContextAt("source-free-capability", lower, ctx)
	if facts := ObserveWorkerFailureChunk(WorkerFailureRecord(outer)); facts == nil || facts.Stage != "result-currentness" || facts.Context != "cancelled" {
		t.Fatal("specific lower fence or cancellation lost")
	}
}
