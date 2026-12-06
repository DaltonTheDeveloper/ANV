package guard

// Real controlled native resources with injected LOCAL publication faults.
// No loaded metadata is used as action authority; test administrator operations
// are distinct from producer calls and never upgrade a failed producer result.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixtureLivePublicationFault(t *testing.T, ctx context.Context, a *podmanAPI, image, originalTX, scenario string) map[string]any {
	t.Helper()
	tx := serviceDigest([]byte("ANV-LIVE-PUBLICATION-FAULT-1/" + scenario + "/" + originalTX))[:32]
	if tx == originalTX {
		t.Fatal("fault transaction collision")
	}
	directory := filepath.Join(t.TempDir(), "publication-fault")
	if InitRuntimeState(directory) != nil {
		t.Fatal("fault private state")
	}
	g, e := newJournaledPodman(ctx, a, image, tx, directory)
	if e != nil {
		t.Fatal("fault selected controller", e)
	}
	defer g.close()
	trace := &providerTrace{root: g.j.base.root, intent: g.j.intent}
	trace.journal(g.j)
	g.w.requestDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, e := a.dial(ctx, network, address)
		if e != nil {
			return nil, e
		}
		trace.mu.Lock()
		trace.connections++
		id := trace.connections
		trace.mu.Unlock()
		return &providerTraceConn{Conn: conn, trace: trace, id: id}, nil
	}
	succeeded := false
	defer func() {
		if !succeeded {
			b, _ := json.Marshal(map[string]any{"classification": "INCOMPLETE_LOCAL_PUBLICATION_FAULT_DIAGNOSTIC_ONLY", "scenario": scenario, "transaction": tx, "container": g.w.cid, "binding": g.binding, "published_records": g.j.records, "trace": trace.snapshot(), "phase": g.j.state.phase, "pending": g.j.state.pending, "fixture_deadline_exceeded": ctx.Err() == context.DeadlineExceeded, "provider_order_qualified": false, "cleanup_authority": false})
			fmt.Println("ANV_PODMAN_LOCAL_PUBLICATION_FAILURE=" + string(b))
		}
	}()
	if g.create(ctx) != nil || g.transition(ctx, podmanContainerStart) != nil {
		t.Fatal("fault actual allocations/native start")
	}
	if g.live == nil || !g.liveMatches() {
		t.Fatal("actual original publication association")
	}
	identity := g.session.identity
	injected := false
	var unpromoted []byte
	var phaseObservation kernelMeasurement
	administratorUnpause := false
	old := g.j.ops
	switch scenario {
	case "sync-before-exec":
		g.j.ops.sync = func(f *os.File) error {
			if filepath.Base(f.Name()) != g.j.recordName(8) {
				return old.sync(f)
			}
			if e := old.sync(f); e != nil {
				return e
			}
			raw, _, e := v2Read(trace.root, g.j.recordName(8), v2RecordLimit)
			if e != nil {
				return e
			}
			unpromoted = append([]byte(nil), raw...)
			injected = true
			return errors.New("synthetic local error after real sync")
		}
		result, e := g.execFinite(ctx, []string{"/bin/true"}, nil)
		if e == nil || result.terminal || result.out != nil || result.stderr != nil || !injected || len(g.j.records) != 8 || !g.j.poisoned || len(unpromoted) == 0 {
			t.Fatal("failed local begin submitted or exposed execution")
		}
	case "phase-during-ack":
		g.j.ops.directory = func(root *os.Root) error {
			if e := old.directory(root); e != nil {
				return e
			}
			prefix := fixtureProviderPrefix(root, g.j.intent)
			if prefix.Count != 10 || prefix.Kind != "pause-ack" {
				return nil
			}
			injected = true
			// Explicit fixture administrator fault, never a producer fallback.
			if status, _, e := a.operation(ctx, podmanContainerUnpause, g.w.cid, nil); e != nil || status != 204 {
				return Err
			}
			administratorUnpause = true
			measurement, e := a.kernelCheck(ctx, g.w.cid, g.session.workspace, &identity, false)
			if e != nil {
				return e
			}
			phaseObservation = measurement
			return nil
		}
		if g.transition(ctx, podmanContainerPause) == nil || !injected || !administratorUnpause || phaseObservation.Frozen || phaseObservation.Identity != identity || len(phaseObservation.Checks) != 8 || len(g.j.records) != 10 || g.j.poisoned {
			t.Fatal("post-ACK changed native phase returned success")
		}
		for _, name := range []string{"native_proc_and_cgroup2", "pidfd_and_birth_binding", "uid_caps_nnp_seccomp", "private_namespaces", "loopback_only_network", "readonly_root_bounded_tmpfs", "effective_resources", "effective_freezer_state"} {
			if !phaseObservation.Checks[name] {
				t.Fatal("fault control changed another native capability")
			}
		}
	default:
		t.Fatal("unsupported actual fault scenario")
	}
	if ctx.Err() != nil || !g.failed || g.live != nil || !g.session.closed || !g.j.closed {
		t.Fatal("fault did not isolate failure/close original handles")
	}
	published := make([][]byte, len(g.j.records))
	for n, raw := range g.j.records {
		published[n] = append([]byte(nil), raw...)
	}
	before := trace.snapshot()
	posts := 0
	for _, event := range before {
		if event.Stage == "request-write" && event.Method == "POST" {
			posts++
		}
	}
	wantPosts := 3
	if scenario == "phase-during-ack" {
		wantPosts = 4
	}
	if posts != wantPosts {
		t.Fatal("local failure admitted an extra producer mutation", posts)
	}
	if g.transition(ctx, podmanContainerUnpause) == nil {
		t.Fatal("failed controller resumed")
	}
	if result, e := g.execFinite(ctx, []string{"/bin/true"}, nil); e == nil || result.terminal || result.out != nil {
		t.Fatal("failed controller exposed next command")
	}
	if b, e := g.frozenFile(ctx, "selected.txt"); e == nil || b != nil {
		t.Fatal("failed controller exported")
	}
	if g.w.remove(ctx) == nil || g.w.removeContainer(ctx) == nil || len(trace.snapshot()) != len(before) {
		t.Fatal("failed immutable mode added legacy/compensating IO")
	}
	g.close()
	// No exec-create was dispatched in the sync case, and the phase case has
	// only error-free known start/pause/unpause receipts. This explicit fixture
	// administrator is not an unknown-request reconciler or producer cleanup.
	if g.w.execBlocked || !g.w.volumeAcknowledged || !g.w.containerAcknowledged {
		t.Fatal("administrator lacks ordinary receipts")
	}
	admin, e := newPodmanLifecycle(a, image, tx)
	if e != nil {
		t.Fatal("fault administrator geometry")
	}
	admin.cid = g.w.cid
	admin.volumeAttempted = true
	admin.volumeAcknowledged = true
	admin.containerAttempted = true
	admin.containerAcknowledged = true
	if admin.owned(ctx) != nil || admin.remove(ctx) != nil {
		t.Fatal("separate fault administrator exact teardown")
	}
	succeeded = true
	return map[string]any{"classification": "SCOPED_NATIVE_LOCAL_PUBLICATION_REFUSAL_ONLY", "scenario": scenario, "transaction": tx, "container": g.w.cid, "binding": g.binding, "original_identity": identity, "injected": injected, "published_records": published, "unpromoted_tail": unpromoted, "journal_poisoned": g.j.poisoned, "fixture_deadline_exceeded": false, "phase_observation": phaseObservation, "administrator_unpause": administratorUnpause, "trace": before, "producer_post_count": posts, "subsequent_requests": 0, "result_withheld": true, "export_withheld": true, "local_handles_closed": true, "immutable_cleanup_refused": true, "administrator_exact_teardown": true, "administrator_scope": "separate-fixture-normal-acknowledged-receipts-only", "full_fault_matrix_qualified": false, "action_barrier": false, "provider_recovery": false, "workspace_admission": false}
}

func TestPodmanLivePublicationFault(t *testing.T) {
	profile, image, tx, scenario := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_OPERATIONS_IMAGE"), os.Getenv("ANV_PODMAN_OPERATIONS_TRANSACTION"), os.Getenv("ANV_PODMAN_PUBLICATION_FAULT")
	if image == "" && tx == "" && scenario == "" {
		t.Skip("actual controlled local publication fault fixture required")
	}
	if profile == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", tx) || (scenario != "sync-before-exec" && scenario != "phase-during-ack") {
		t.Fatal("incomplete actual local publication fault fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal("fault selected service", e)
	}
	defer a.close()
	result := fixtureLivePublicationFault(t, ctx, a, image, tx, scenario)
	b, e := json.Marshal(result)
	if e != nil {
		t.Fatal(e)
	}
	fmt.Println("ANV_PODMAN_LOCAL_PUBLICATION_OBSERVATION=" + string(b))
}
