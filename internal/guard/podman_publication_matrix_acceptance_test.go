package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fixturePublicationMatrix(t *testing.T, ctx context.Context, a *podmanAPI, image, originalTX, name string) map[string]any {
	t.Helper()
	plan, ok := publicationPlan(name)
	if !ok {
		t.Fatal("unlisted actual matrix plan")
	}
	mode, _, _ := strings.Cut(name, ":")
	tx := serviceDigest([]byte("ANV-PUBLICATION-MATRIX-1/" + name + "/" + originalTX))[:32]
	if tx == originalTX {
		t.Fatal("matrix transaction collision")
	}
	directory := filepath.Join(t.TempDir(), "publication-matrix")
	if InitRuntimeState(directory) != nil {
		t.Fatal("matrix private state")
	}
	g, e := newJournaledPodman(ctx, a, image, tx, directory)
	if e != nil {
		t.Fatal("matrix fresh controller", e)
	}
	defer g.close()
	trace := &providerTrace{root: g.j.base.root, intent: g.j.intent}
	trace.journal(g.j)
	wire := newPublicationWire()
	g.w.requestDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		wire.mu.Lock()
		wire.v.Dials++
		wire.mu.Unlock()
		conn, e := a.dial(ctx, network, address)
		if e != nil {
			return nil, e
		}
		trace.mu.Lock()
		trace.connections++
		id := trace.connections
		trace.mu.Unlock()
		return &publicationConn{providerTraceConn: &providerTraceConn{Conn: conn, trace: trace, id: id}, wire: wire}, nil
	}
	succeeded := false
	defer func() {
		if !succeeded {
			b, _ := json.Marshal(map[string]any{"classification": "INCOMPLETE_PUBLICATION_MATRIX_ONLY", "case": name, "transaction": tx, "container": g.w.cid, "binding": g.binding, "published_records": g.j.records, "trace": trace.snapshot(), "wire": wire.snapshot(), "phase": g.j.state.phase, "pending": g.j.state.pending, "fixture_deadline_exceeded": ctx.Err() == context.DeadlineExceeded, "cleanup_authority": false})
			fmt.Println("ANV_PUBLICATION_MATRIX_FAILURE=" + string(b))
		}
	}()
	if g.create(ctx) != nil || g.transition(ctx, podmanContainerStart) != nil || !g.liveMatches() {
		t.Fatal("matrix actual allocations/original native start")
	}
	original := g.session
	identity := original.identity
	if plan.prePause && g.transition(ctx, podmanContainerPause) != nil {
		t.Fatal("matrix normal pause prelude")
	}
	opCtx, cancelOperation := context.WithCancel(ctx)
	defer cancelOperation()
	injected := 0
	var tail []byte
	oldDirectory := g.j.ops.directory
	g.j.ops.directory = func(root *os.Root) error {
		if e := oldDirectory(root); e != nil {
			return e
		}
		prefix := fixtureProviderPrefix(root, g.j.intent)
		if prefix.Count != plan.index+1 || prefix.Kind != plan.kind {
			return nil
		}
		raw, _, e := v2Read(root, g.j.recordName(plan.index), v2RecordLimit)
		if e != nil {
			return e
		}
		tail = append([]byte(nil), raw...)
		injected++
		if mode == "cancel" {
			cancelOperation()
			return nil
		}
		return errors.New("synthetic publication failure after real directory sync")
	}
	if plan.execution {
		r, e := g.execFinite(opCtx, publicationArgv(), nil)
		if e == nil || !reflect.DeepEqual(r, podmanExecResult{}) {
			t.Fatal("matrix publication exposed execution result")
		}
	} else {
		op := podmanContainerPause
		if plan.prePause {
			op = podmanContainerUnpause
		}
		if g.transition(opCtx, op) == nil {
			t.Fatal("matrix publication exposed transition success")
		}
	}
	wantCount := plan.index
	if mode == "cancel" {
		wantCount++
	}
	if injected != 1 || len(tail) == 0 || ctx.Err() != nil || (opCtx.Err() == context.Canceled) != (mode == "cancel") || !g.failed || g.live != nil || g.session != original || !original.closed || g.owned == nil || !g.owned.closed || !g.j.closed || g.j.poisoned != (mode == "directory-error") || len(g.j.records) != wantCount {
		t.Fatal("matrix context/promotion/poison/original ownership outcome")
	}
	var one [1]byte
	if _, e := g.owned.data.Read(one[:]); !errors.Is(e, os.ErrClosed) || g.owned.lifetime.current(identity) == nil || g.owned.parent.current(a.provision, g.w.volume) == nil {
		t.Fatal("matrix original local capability not closed")
	}
	published := make([][]byte, len(g.j.records))
	for n, raw := range g.j.records {
		published[n] = append([]byte(nil), raw...)
	}
	before, beforeWire := trace.snapshot(), wire.snapshot()
	requests, posts := 0, 0
	for _, event := range before {
		if event.Stage == "request-write" {
			requests++
			if event.Method == "POST" {
				posts++
			}
		}
	}
	if posts != plan.posts || beforeWire.Dials != requests || len(beforeWire.Writes) != requests || beforeWire.Failed || !reflect.DeepEqual(beforeWire.Bytes, beforeWire.Returned) {
		t.Fatal("matrix unexpected partial/extra producer dispatch")
	}
	// Supported actual-phase probes use the LIVE outer context, never opCtx.
	if plan.paused {
		if g.transition(ctx, podmanContainerUnpause) == nil {
			t.Fatal("failed matrix controller resumed from paused state")
		}
	} else if r, e := g.execFinite(ctx, publicationArgv(), nil); e == nil || !reflect.DeepEqual(r, podmanExecResult{}) {
		t.Fatal("failed matrix controller exposed next command")
	}
	if b, e := g.frozenFile(ctx, "selected.txt"); e == nil || b != nil {
		t.Fatal("failed matrix controller exposed export")
	}
	if g.w.remove(ctx) == nil || g.w.removeContainer(ctx) == nil || !reflect.DeepEqual(trace.snapshot(), before) || !reflect.DeepEqual(wire.snapshot(), beforeWire) || ctx.Err() != nil || a.current(ctx) != nil {
		t.Fatal("matrix further traced producer IO/legacy fallback or unhealthy outer control")
	}
	blocked := plan.execution && plan.kind != "exec-create-begin"
	if g.w.execBlocked != blocked {
		t.Fatal("matrix producer exec ambiguity flag changed")
	}
	// Independently retained original201 ID plus original known trace association.
	// Never derive administrator authority from the unpromoted tail/journal.
	var execRaw []byte
	if blocked {
		if len(beforeWire.Receipts) != 1 || beforeWire.Receipts[0].CID != g.w.cid {
			t.Fatal("matrix missing independent original exec-create receipt")
		}
		receipt := beforeWire.Receipts[0]
		status, raw, e := a.operation(ctx, podmanExecInspect, receipt.ID, nil)
		terminal := plan.kind == "exec-terminal-ack"
		code, done, check := podmanExecState(raw, receipt.ID, g.w.cid, publicationArgv(), false, terminal)
		if e != nil || status != 200 || check != nil || code != 0 || done != terminal {
			t.Fatal("matrix administrator exact original execution state")
		}
		execRaw = append([]byte(nil), raw...)
		started, prestart, terminalReads := 0, 0, 0
		for _, event := range before {
			if event.Stage == "request-write" && event.Resource == "/v4.9.3/libpod/exec/"+receipt.ID+"/start" {
				started++
			}
			if event.Stage == "request-write" && event.Resource == "/v4.9.3/libpod/exec/"+receipt.ID+"/json" {
				if event.Prefix.Count == 9 {
					prestart++
				}
				if event.Prefix.Count == 11 {
					terminalReads++
				}
			}
		}
		if prestart != 1 || terminal && (started != 1 || terminalReads == 0) || !terminal && (started != 0 || terminalReads != 0) {
			t.Fatal("matrix original never-started/terminal trace receipts missing")
		}
		if terminal {
			if len(beforeWire.Streams) != 1 || beforeWire.Streams[0].ID != receipt.ID {
				t.Fatal("matrix missing original complete known terminal IO")
			}
		} else if len(beforeWire.Streams) != 0 {
			t.Fatal("matrix unexpected terminal IO before start")
		}
	} else if len(beforeWire.Receipts) != 0 {
		t.Fatal("matrix unexpected exec receipt")
	}
	if !blocked && len(beforeWire.Streams) != 0 {
		t.Fatal("matrix unexpected exec stream")
	}
	measurement, e := a.kernelCheck(ctx, g.w.cid, original.workspace, &identity, plan.paused)
	binding, bindingError := makeV2Binding(ctx, a, image, tx)
	if e != nil || bindingError != nil || binding != g.binding || measurement.Identity != identity || measurement.Frozen != plan.paused || len(measurement.Checks) != 8 {
		t.Fatal("matrix administrator native phase/binding positive control")
	}
	for _, key := range []string{"native_proc_and_cgroup2", "pidfd_and_birth_binding", "uid_caps_nnp_seccomp", "private_namespaces", "loopback_only_network", "readonly_root_bounded_tmpfs", "effective_resources", "effective_freezer_state"} {
		if !measurement.Checks[key] {
			t.Fatal("matrix native check", key)
		}
	}
	if !reflect.DeepEqual(trace.snapshot(), before) || !reflect.DeepEqual(wire.snapshot(), beforeWire) {
		t.Fatal("matrix late traced producer IO before administrator teardown")
	}
	g.close()
	admin, e := newPodmanLifecycle(a, image, tx)
	if e != nil || !g.w.volumeAcknowledged || !g.w.containerAcknowledged || g.w.execBlocked != blocked {
		t.Fatal("matrix administrator receipt/mode scope")
	}
	admin.cid = g.w.cid
	admin.volumeAttempted, admin.volumeAcknowledged = true, true
	admin.containerAttempted, admin.containerAcknowledged = true, true
	if admin.owned(ctx) != nil || admin.remove(ctx) != nil || ctx.Err() != nil {
		t.Fatal("matrix separate known-receipt administrator teardown")
	}
	succeeded = true
	return map[string]any{"classification": "SCOPED_NATIVE_PUBLICATION_SEAM_ONLY", "case": name, "transaction": tx, "container": g.w.cid, "binding": g.binding, "original_identity": identity, "published_records": published, "publication_tail": tail, "injected_count": injected, "journal_poisoned": g.j.poisoned, "operation_context_canceled": mode == "cancel", "fixture_deadline_exceeded": false, "outer_service_healthy": true, "producer_failed": true, "original_owned_caps_closed": true, "producer_exec_blocked": blocked, "trace": before, "wire": beforeWire, "producer_post_count": posts, "subsequent_traced_io": 0, "result_withheld": true, "export_withheld": true, "legacy_cleanup_refused": true, "administrator_exec_inspect": execRaw, "administrator_native_phase": measurement, "administrator_exact_teardown": true, "administrator_scope": "separate-fixture-original-known-receipts-only", "full_fault_matrix_qualified": false, "action_barrier": false, "provider_recovery": false, "workspace_admission": false}
}

func TestPodmanPublicationMatrix(t *testing.T) {
	profile, image, tx, name := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_OPERATIONS_IMAGE"), os.Getenv("ANV_PODMAN_OPERATIONS_TRANSACTION"), os.Getenv("ANV_PUBLICATION_MATRIX_CASE")
	if image == "" && tx == "" && name == "" {
		t.Skip("actual controlled publication matrix case required")
	}
	if _, ok := publicationPlan(name); !ok || profile == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", tx) {
		t.Fatal("incomplete publication matrix selection")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal("matrix selected service", e)
	}
	defer a.close()
	row := fixturePublicationMatrix(t, ctx, a, image, tx, name)
	b, e := json.Marshal(row)
	if e != nil {
		t.Fatal(e)
	}
	fmt.Println("ANV_PUBLICATION_MATRIX_OBSERVATION=" + string(b))
}
