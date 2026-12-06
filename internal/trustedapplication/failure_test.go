package trustedapplication

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
)

func TestApplicationClosedFailureRecords(t *testing.T) {
	first := ownerFailureAt("ready-frame", Err)
	later := ownerFailureAt("connection-close", first)
	if later.Error() != Err.Error() || !errors.Is(later, Err) || FailureCodes(later).ClientStage != "ready-frame" || WorkerFailureRecord(later) != nil {
		t.Fatal("owner class/first failure/role changed")
	}
	var own *failure
	if !errors.As(later, &own) {
		t.Fatal("diagnostic type unavailable")
	}
	copy := FailureCodes(later)
	copy.ClientStage = "private-path"
	if FailureCodes(later).ClientStage != "ready-frame" {
		t.Fatal("facts aliased")
	}
	worker := workerFailureAt("guard-prepare", nil)
	worker = workerFailureAt("worker-context", worker)
	if worker.Error() != Err.Error() || !errors.Is(worker, Err) || errors.Is(worker, guard.Err) || FailureCodes(worker).WorkerStage != "guard-prepare" || FailureRecord(worker) != nil {
		t.Fatal("worker class/first failure/role changed")
	}
	if FailureRecord(nil) != nil || FailureRecord(Err) != nil || FailureRecord(errors.New("private secret")) != nil || WorkerFailureRecord(Err) != nil {
		t.Fatal("untyped error gained record")
	}
	raw := WorkerFailureRecord(worker)
	facts := parseWorkerFailure(raw)
	if facts == nil || facts.WorkerStage != "guard-prepare" || len(raw) > 512 {
		t.Fatal("canonical positive")
	}
	for _, bad := range [][]byte{raw[:len(raw)-1], raw[:len(raw)/2], append([]byte(" "), raw...), bytes.Replace(raw, []byte(`"worker_stage":"guard-prepare"`), []byte(`"worker_stage":"private-secret"`), 1), bytes.Replace(raw, []byte(`"guard_stage":"unavailable"`), []byte(`"guard_stage":"private-secret"`), 1), bytes.Replace(raw, []byte(`"kind":"anv-guarded-application-worker-failure-1"`), []byte(`"kind":"anv-remote-worker-failure-1"`), 1), bytes.Replace(raw, []byte(`"guard_stage":"unavailable"}`), []byte(`"guard_stage":"unavailable","value":"synthetic-secret"}`), 1), bytes.Replace(raw, []byte(`"guard_stage":"unavailable"}`), []byte(`"guard_stage":"unavailable","guard_stage":"unavailable"}`), 1)} {
		if parseWorkerFailure(bad) != nil {
			t.Fatal("noncanonical/foreign/private record accepted")
		}
	}
	outer := fmt.Errorf("private callback path: %w", first)
	if bytes.Contains(FailureRecord(outer), []byte("private")) {
		t.Fatal("outer raw error retained")
	}
	if codes := FailureCodes(ownerFailureAt("private secret", nil)); codes.ClientStage != "unavailable" {
		t.Fatal("unknown stage retained")
	}
}

func TestApplicationFailureStderrNeverAdmits(t *testing.T) {
	for _, mode := range []string{"record", "partial-record", "extra-json", "record-tail", "raw-stderr", "callback-refusal"} {
		t.Run(mode, func(t *testing.T) {
			f := applicationFixture(t)
			var callbacks atomic.Int32
			var delivered atomic.Bool
			f.peer = func(ch ssh.Channel) uint32 {
				var h hello
				if aa.ReadFrame(ch, aa.PublicLimit, &h) != nil {
					return 1
				}
				if mode == "callback-refusal" {
					v, e := aa.Verify(h.Approval, time.Now())
					if e != nil {
						return 1
					}
					b, _ := aa.Bootstrap(v, h.Nonce)
					if aa.WriteFrame(ch, aa.PublicLimit, ready{"anv-guarded-application-ready-1", 1, h.Nonce, h.RequestSHA256, h.Receipt, h.Worker, b}) != nil {
						return 1
					}
				} else {
					raw := WorkerFailureRecord(workerFailureAt("guard-prepare", nil))
					switch mode {
					case "partial-record":
						raw = raw[:len(raw)/2]
					case "extra-json":
						raw = bytes.Replace(raw, []byte(`"guard_stage":"unavailable"}`), []byte(`"guard_stage":"unavailable","value":"synthetic-private-value"}`), 1)
					case "record-tail":
						raw = append(raw, []byte("synthetic-private-tail\n")...)
					case "raw-stderr":
						raw = []byte("synthetic-private-error\n")
					}
					ch.Stderr().Write(raw)
				}
				var values aa.SelectedValues
				if aa.ReadFrame(ch, aa.SelectedLimit, &values) == nil {
					delivered.Store(true)
				}
				values.Clear()
				return 1
			}
			done := f.server(t, applicationOperations{}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			outcome, e := runUsing(ctx, f.profile, f.profileSHA, f.verified(t), func() bool { return true }, func(aa.BootstrapRequest) (aa.SelectedValues, error) {
				callbacks.Add(1)
				return aa.SelectedValues{}, errors.New("synthetic private unlock path")
			}, nil)
			if e == nil || e.Error() != Err.Error() || !errors.Is(e, Err) || outcome.Current() || outcome.Succeeded() || delivered.Load() {
				t.Fatal("refusal/outcome changed")
			}
			if <-done != nil {
				t.Fatal("peer join")
			}
			facts := FailureCodes(e)
			wantCallbacks := int32(0)
			if mode == "callback-refusal" {
				wantCallbacks = 1
				if facts.ClientStage != "lazy-resolver" || facts.StderrSeen {
					t.Fatal("callback fence")
				}
			} else if !facts.StderrSeen {
				t.Fatal("stderr not rejected")
			}
			if callbacks.Load() != wantCallbacks {
				t.Fatal("resolver order")
			}
			wantHint := mode == "record" || mode == "record-tail"
			if (facts.WorkerStage == "guard-prepare") != wantHint {
				t.Fatal("closed optional hint")
			}
			record := FailureRecord(e)
			if len(record) > 512 || bytes.Contains(record, []byte("synthetic-private")) || bytes.Contains(record, []byte("unlock")) {
				t.Fatal("private bytes retained")
			}
		})
	}
}

func TestApplicationFailureEntryPreservesNoAction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := Serve(ctx, ConfigPath, nil, nil)
	if e == nil || e.Error() != Err.Error() || !errors.Is(e, Err) || FailureCodes(e).WorkerStage != "worker-entry" || len(WorkerFailureRecord(e)) == 0 {
		t.Fatal("worker entry fence")
	}
	var body map[string]any
	raw := FailureRecord(ownerFailureAt("profile", Err))
	if json.Unmarshal(bytes.TrimSuffix(bytes.TrimPrefix(raw, []byte(FailurePrefix)), []byte{'\n'}), &body) != nil || len(body) != 5 || strings.Contains(string(raw), "authority") {
		t.Fatal("fixed domain")
	}
}
