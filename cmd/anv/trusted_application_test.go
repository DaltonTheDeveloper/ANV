package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	ta "github.com/DaltonTheDeveloper/ANV/internal/trustedapplication"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
	"golang.org/x/crypto/ssh"
)

type trustedApplicationFixture struct {
	owner, private, profile, profileSHA, image, manifest string
	plan, planSHA, signature, missingUnlock              string
	planArgs, runArgs                                    []string
}

func newTrustedApplicationFixture(t *testing.T) trustedApplicationFixture {
	t.Helper()
	f := trustedApplicationFixture{owner: filepath.Join(t.TempDir(), "owner"), image: "sha256:" + strings.Repeat("a", 64), manifest: strings.Repeat("b", 64)}
	if securefs.MkdirPrivate(f.owner) != nil {
		t.Fatal("native private owner fixture")
	}
	f.private = filepath.Join(f.owner, "vault")
	if securefs.MkdirPrivate(f.private) != nil {
		t.Fatal("native private vault fixture")
	}
	r, e := vault.PrivateRoot(f.private)
	if e != nil {
		t.Fatal("native fixture vault")
	}
	key := bytes.Repeat([]byte{42}, 32)
	defer clear(key)
	_, imported := vault.Import(r, key, []byte("APP_A=synthetic-selected-A-not-for-output\nAPP_B=synthetic-unselected-B-not-for-output\n"))
	initialized := vault.InitOwner(r)
	binding, bound := vault.ApplicationBinding(r)
	closed := r.Close()
	if imported != nil || initialized != nil || bound != nil || closed != nil {
		t.Fatal("synthetic encrypted vault/authority fixture")
	}
	transport := filepath.Join(f.owner, "application-transport.key")
	var out bytes.Buffer
	if run(context.Background(), []string{"trusted-app-keygen", transport}, workPlanNoRead{}, &out) != nil {
		t.Fatal("actual application transport keygen route")
	}
	if _, _, _, _, e := ssh.ParseAuthorizedKey(out.Bytes()); e != nil {
		t.Fatal("public application transport key output")
	}
	host, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("synthetic host authority")
	}
	hostKey, e := ssh.NewPublicKey(host)
	if e != nil {
		t.Fatal("synthetic host public wire key")
	}
	description := ta.Description{Kind: ta.DescriptionKind,
		Worker:  aa.WorkerBinding{Machine: strings.Repeat("c", 32), Boot: "11111111-2222-3333-4444-555555555555", Architecture: "amd64", WorkerSHA256: strings.Repeat("d", 64), ConfigSHA256: strings.Repeat("e", 64)},
		Backend: "docker", Image: f.image, ManifestSHA256: f.manifest, AuthoritySHA256: binding.AuthoritySHA256, DataKeys: []string{"APP_A", "APP_B"}}
	raw, e := json.Marshal(description)
	if e != nil {
		t.Fatal("public description fixture")
	}
	descriptionPath := filepath.Join(f.owner, "description.json")
	writeOnlineFixture(t, descriptionPath, raw)
	f.profile = filepath.Join(f.owner, "application-profile.json")
	out.Reset()
	if run(context.Background(), []string{"trusted-app-profile", f.profile, transport, "127.0.0.1:1", "anvappworker", base64.StdEncoding.EncodeToString(hostKey.Marshal()), descriptionPath, aa.Hash(raw)}, workPlanNoRead{}, &out) != nil {
		t.Fatal("actual pinned application profile route")
	}
	f.profileSHA = strings.TrimSuffix(out.String(), "\n")
	if !aa.Digest(f.profileSHA) {
		t.Fatal("bare profile digest")
	}
	f.plan, f.signature = filepath.Join(f.owner, "application-plan.json"), filepath.Join(f.owner, "application-signature")
	f.missingUnlock = filepath.Join(f.owner, "intentionally-absent-unlock.key")
	f.planArgs = []string{"trusted-app-plan", f.private, f.profile, f.profileSHA, f.image, f.manifest, "APP_A", f.plan, "/application", "public-argument"}
	f.runArgs = []string{"trusted-app-run", f.private, f.profile, f.profileSHA, f.plan, f.signature, f.missingUnlock}
	return f
}

func (f *trustedApplicationFixture) prepare(t *testing.T) {
	t.Helper()
	var out bytes.Buffer
	if run(context.Background(), f.planArgs, workPlanNoRead{}, &out) != nil {
		t.Fatal("actual application plan creation")
	}
	f.planSHA = strings.TrimSuffix(out.String(), "\n")
	out.Reset()
	if run(context.Background(), []string{"trusted-app-approve", f.private, f.plan, f.planSHA, f.signature}, workPlanNoRead{}, &out) != nil {
		t.Fatal("actual distinct application approval")
	}
	raw, e := os.ReadFile(f.signature)
	if e != nil || len(raw) != ed25519.SignatureSize || out.String() != aa.Hash(raw)+"\n" {
		t.Fatal("raw signature private publication and digest")
	}
}

func TestTrustedApplicationCLIPublicPlanReviewApprovalAndDomains(t *testing.T) {
	f := newTrustedApplicationFixture(t)
	// Public control bytes must stay JSON-quoted in the owner review display.
	f.planArgs = append(f.planArgs, "public\x1b]52;c;canary\a")
	f.prepare(t)
	raw, e := os.ReadFile(f.plan)
	p, decoded := aa.Decode(raw, time.Now())
	if e != nil || decoded != nil || aa.Hash(raw) != f.planSHA || p.Keys[0] != "APP_A" || len(p.Keys) != 1 || p.Profile != aa.Profile || p.Network != "none" || p.Input != "none" || p.Output != "discard" || p.Artifacts != "none" || p.Image != f.image || p.ManifestSHA256 != f.manifest || p.Argv[0] != "/application" {
		t.Fatal("complete distinct canonical public intent")
	}
	for _, secret := range []string{"synthetic-selected-A-not-for-output", "synthetic-unselected-B-not-for-output"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("selected values in public plan")
		}
	}
	var out bytes.Buffer
	if run(context.Background(), []string{"trusted-app-review", f.plan, f.planSHA}, workPlanNoRead{}, &out) != nil || bytes.ContainsAny(out.Bytes(), "\x1b\a") {
		t.Fatal("review emits only safely quoted public intent")
	}
	var displayed aa.Plan
	if json.Unmarshal(out.Bytes(), &displayed) != nil || displayed.Nonce != p.Nonce || len(displayed.Keys) != 1 {
		t.Fatal("reviewed exact intent")
	}
	for _, args := range [][]string{
		{"trusted-app-approve", f.private, f.plan, strings.Repeat("0", 64), filepath.Join(f.owner, "bad-sig")},
		{"approve", f.private, f.plan, f.planSHA, filepath.Join(f.owner, "legacy-sig")},
		{"work-plan", filepath.Join(f.owner, "work-plan"), "trusted-app-run", f.private, f.profile, f.profileSHA, f.plan, f.signature, f.missingUnlock},
		f.planArgs,
		{"trusted-app-approve", f.private, f.plan, f.planSHA, f.signature},
	} {
		out.Reset()
		if run(context.Background(), args, workPlanNoRead{}, &out) == nil || out.Len() != 0 {
			t.Fatal("domain mismatch, digest mismatch or overwrite accepted")
		}
	}
	for _, name := range []string{f.plan, f.signature, f.profile} {
		private, e := readOnlineAgentFile(name, aa.PublicLimit)
		if e != nil {
			t.Fatal("published native private file custody")
		}
		clear(private.raw)
	}
}

func TestTrustedApplicationCLIRunSeamIsOneUseAndUnlockPathRemainsUnread(t *testing.T) {
	f := newTrustedApplicationFixture(t)
	f.prepare(t)
	called, checked := 0, 0
	execute := func(ctx context.Context, profile, expected string, attempt *vault.ApplicationAttempt, unlock string) (trustedApplicationCompleted, error) {
		called++
		if profile != f.profile || expected != f.profileSHA || unlock != f.missingUnlock || attempt == nil || attempt.Begin() != nil {
			t.Fatal("exact explicit backend boundary")
		}
		if _, e := os.Lstat(unlock); !os.IsNotExist(e) {
			t.Fatal("absent unlock fixture changed")
		}
		if _, e := aa.Verify(attempt.Proof(), time.Now()); e != nil {
			t.Fatal("only exact signed proof reaches backend")
		}
		// This is only a CLI seam control. It neither resolves values nor claims
		// that a native worker ran; actual Ready/intake is tested by the backend.
		return trustedApplicationCompleted{true, func() bool { checked++; return attempt.Current() }}, nil
	}
	var out bytes.Buffer
	if runTrustedApplicationUsing(context.Background(), f.runArgs, workPlanNoRead{}, &out, execute) != nil || out.String() != trustedApplicationSucceeded || called != 1 || checked != 2 {
		t.Fatal("one-use status-only pipeline or final currentness fence")
	}
	out.Reset()
	if runTrustedApplicationUsing(context.Background(), f.runArgs, workPlanNoRead{}, &out, execute) == nil || called != 1 || out.Len() != 0 {
		t.Fatal("spent application attempt replayed")
	}
	entries, e := filepath.Glob(filepath.Join(f.private, "application-used-*"))
	if e != nil || len(entries) != 1 {
		t.Fatal("durable one-use reservation not retained")
	}
}

func TestTrustedApplicationCLIReviewEscapesUnicodeControls(t *testing.T) {
	f := newTrustedApplicationFixture(t)
	f.planArgs = append(f.planArgs, "C1:\u009b6n\u009d52;c;canary\u009c", "bidi:\u202e\u2066text\u2069", "UTF8:日本語☃😀", "DEL:\x7f")
	f.prepare(t)
	before, e := os.ReadFile(f.plan)
	if e != nil {
		t.Fatal("canonical reviewed plan fixture")
	}
	var out bytes.Buffer
	if run(context.Background(), []string{"trusted-app-review", f.plan, f.planSHA}, workPlanNoRead{}, &out) != nil {
		t.Fatal("ASCII-only review output")
	}
	for _, b := range out.Bytes() {
		if b >= 0x7f || b < 0x20 && b != '\n' {
			t.Fatal("raw non-ASCII/terminal control in review display")
		}
	}
	for _, escaped := range []string{`\u009b`, `\u009d`, `\u009c`, `\u202e`, `\u2066`, `\u2069`, `\u65e5`, `\ud83d\ude00`, `\u007f`} {
		if !bytes.Contains(out.Bytes(), []byte(escaped)) {
			t.Fatal("review omitted an explicit Unicode escape")
		}
	}
	var canonical, displayed aa.Plan
	if json.Unmarshal(before, &canonical) != nil || json.Unmarshal(out.Bytes(), &displayed) != nil {
		t.Fatal("review is not valid JSON")
	}
	decoded, e := json.Marshal(displayed)
	after, re := os.ReadFile(f.plan)
	if e != nil || re != nil || !bytes.Equal(decoded, before) || !bytes.Equal(after, before) || aa.Hash(after) != f.planSHA || canonical.Nonce != displayed.Nonce || !bytes.Contains(out.Bytes(), []byte("\n  \"kind\"")) {
		t.Fatal("display changed canonical approval semantics, bytes, digest or pretty layout")
	}
}

func TestTrustedApplicationCLIEarlyRefusalsNeverReachExecutorOrReadInput(t *testing.T) {
	f := newTrustedApplicationFixture(t)
	f.prepare(t)
	called := 0
	execute := func(context.Context, string, string, *vault.ApplicationAttempt, string) (trustedApplicationCompleted, error) {
		called++
		return trustedApplicationCompleted{}, ta.Err
	}
	bad := [][]string{
		f.runArgs[:6], append(append([]string(nil), f.runArgs...), "extra"),
		{"trusted-app-unknown", f.missingUnlock},
		{"trusted-app-worker", "/etc/anv/remote-worker.json"},
		{"trusted-app-describe", "/etc/anv/remote-worker.json"},
		{"trusted-app-review", f.plan, "bad"},
	}
	wrongProfile := append([]string(nil), f.runArgs...)
	wrongProfile[3] = strings.Repeat("0", 64)
	bad = append(bad, wrongProfile)
	for _, args := range bad {
		var out bytes.Buffer
		if runTrustedApplicationUsing(context.Background(), args, workPlanNoRead{}, &out, execute) == nil || out.Len() != 0 || called != 0 {
			t.Fatal("early refusal crossed executor or input boundary")
		}
	}
	for _, prefix := range [][]string{{"--key-file", f.missingUnlock}, {"--runtime-state", f.owner}, {"--podman-profile", f.owner}} {
		var out bytes.Buffer
		if run(context.Background(), append(prefix, f.runArgs...), workPlanNoRead{}, &out) == nil || out.Len() != 0 {
			t.Fatal("legacy option acquired application/unlock authority")
		}
	}
	for _, keys := range []string{"APP_B,APP_A", "APP_A,app_a", "HOME", "LD_PRELOAD", "NOT_ENROLLED", ""} {
		args := append([]string(nil), f.planArgs...)
		args[6], args[7] = keys, filepath.Join(f.owner, "bad-plan")
		var out bytes.Buffer
		if run(context.Background(), args, workPlanNoRead{}, &out) == nil || out.Len() != 0 {
			t.Fatal("unreviewed/runtime-control key names admitted")
		}
	}
	// A well-formed, owner-private but invalid signature must fail before any
	// durable attempt is reserved or executor/unlock interaction takes place.
	sig, e := os.ReadFile(f.signature)
	if e != nil {
		t.Fatal("signature fixture")
	}
	sig[0] ^= 1
	if os.WriteFile(f.signature, sig, 0600) != nil {
		t.Fatal("signature negative fixture")
	}
	var out bytes.Buffer
	if runTrustedApplicationUsing(context.Background(), f.runArgs, workPlanNoRead{}, &out, execute) == nil || called != 0 || out.Len() != 0 {
		t.Fatal("invalid signature admitted")
	}
	entries, _ := filepath.Glob(filepath.Join(f.private, "application-used-*"))
	if len(entries) != 0 {
		t.Fatal("invalid public input minted a reservation")
	}
}

type trustedApplicationWriter struct{ write func([]byte) (int, error) }

func (w trustedApplicationWriter) Write(b []byte) (int, error) { return w.write(b) }

func TestTrustedApplicationCLICompletionAndFailureFences(t *testing.T) {
	for _, mode := range []string{"checked-failed", "unknown", "forged-sealed-error", "not-current", "post-write-not-current", "cancel", "short-write", "write-error"} {
		t.Run(mode, func(t *testing.T) {
			f := newTrustedApplicationFixture(t)
			f.prepare(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			execute := func(_ context.Context, _, _ string, a *vault.ApplicationAttempt, _ string) (trustedApplicationCompleted, error) {
				if a.Begin() != nil {
					t.Fatal("one-use backend handoff")
				}
				if mode == "unknown" {
					return trustedApplicationCompleted{}, errors.New("synthetic-private-error-must-not-render")
				}
				if mode == "forged-sealed-error" {
					return trustedApplicationCompleted{}, errTrustedApplicationCheckedFalse
				}
				if mode == "cancel" {
					cancel()
				}
				return trustedApplicationCompleted{mode != "checked-failed", func() bool {
					calls++
					return mode != "not-current" && (mode != "post-write-not-current" || calls < 2)
				}}, nil
			}
			var out bytes.Buffer
			writer := trustedApplicationWriter{func(b []byte) (int, error) {
				if mode == "short-write" {
					return 0, nil
				}
				if mode == "write-error" {
					return 0, io.ErrClosedPipe
				}
				return out.Write(b)
			}}
			e := runTrustedApplicationUsing(ctx, f.runArgs, workPlanNoRead{}, writer, execute)
			if mode == "checked-failed" {
				if e != errTrustedApplicationCheckedFalse {
					t.Fatal("finalized false did not retain its private outcome domain")
				}
			} else if !errors.Is(e, ta.Err) {
				t.Fatal("unknown/cancelled/output failure granted a checked outcome")
			}
			if mode == "checked-failed" && out.String() != trustedApplicationFailed {
				t.Fatal("checked application false lost its fixed status")
			}
			if mode != "checked-failed" && mode != "post-write-not-current" && out.Len() != 0 {
				t.Fatal("unknown completion produced an application status")
			}
		})
	}
}

func TestTrustedApplicationCLICheckedFalseFinalization(t *testing.T) {
	for _, mode := range []string{"checked-false", "pre-output-current", "post-output-current", "close-error", "cancel-on-close", "cancel-on-output", "output-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			checked, closed := 0, 0
			current := func() bool {
				checked++
				return mode != "pre-output-current" && (mode != "post-output-current" || checked < 2)
			}
			closeRoot := func() error {
				closed++
				if mode == "close-error" {
					return errors.New("synthetic-private-close-error-not-for-output")
				}
				if mode == "cancel-on-close" {
					cancel()
				}
				return nil
			}
			var out bytes.Buffer
			writer := trustedApplicationWriter{func(b []byte) (int, error) {
				if mode == "output-error" {
					return 0, io.ErrClosedPipe
				}
				n, e := out.Write(b)
				if mode == "cancel-on-output" {
					cancel()
				}
				return n, e
			}}
			e := finalizeTrustedApplication(ctx, false, writer, current, closeRoot)
			if mode == "checked-false" {
				if e != errTrustedApplicationCheckedFalse || checked != 2 || closed != 1 || out.String() != trustedApplicationFailed {
					t.Fatal("false outcome sealed before all finalization gates")
				}
			} else if e == errTrustedApplicationCheckedFalse || !errors.Is(e, ta.Err) {
				t.Fatal("owner finalization failure could acquire exit2 domain")
			}
			if mode == "post-output-current" && (out.String() != trustedApplicationFailed || closed != 0) {
				t.Fatal("post-output failure control did not reach the intended boundary")
			}
			if (mode == "close-error" || mode == "cancel-on-close") && (out.String() != trustedApplicationFailed || checked != 2 || closed != 1) {
				t.Fatal("close/cancellation contrast did not reach the intended boundary")
			}
		})
	}
	if errors.New(errTrustedApplicationCheckedFalse.Error()) == errTrustedApplicationCheckedFalse || errors.Is(ta.Err, errTrustedApplicationCheckedFalse) {
		t.Fatal("text or generic refusal acquired sealed outcome authority")
	}
}

func trustedApplicationOwnerFailureFixture(t *testing.T) error {
	t.Helper()
	f := newTrustedApplicationFixture(t)
	f.prepare(t)
	r, e := vault.PrivateRoot(f.private)
	if e != nil {
		t.Fatal("diagnostic fixture private root")
	}
	defer r.Close()
	plan, pe := os.ReadFile(f.plan)
	sig, se := os.ReadFile(f.signature)
	if pe != nil || se != nil {
		t.Fatal("diagnostic fixture signed public inputs")
	}
	attempt, e := vault.ReserveApplication(r, plan, sig)
	if e != nil {
		t.Fatal("diagnostic fixture one-use reservation")
	}
	// This real backend failure stops at a missing public profile. It neither
	// connects to a worker nor reads an unlock key or selected environment.
	_, failure := ta.Run(context.Background(), filepath.Join(f.owner, "missing-profile.json"), f.profileSHA, attempt, f.missingUnlock)
	if failure == nil || len(ta.FailureRecord(failure)) == 0 || r.Close() != nil {
		t.Fatal("real backend closed profile diagnostic unavailable")
	}
	return failure
}

func TestTrustedApplicationCLIFailureRecordsAreClosedRoleScopedAndCauseFree(t *testing.T) {
	ownerFailure := trustedApplicationOwnerFailureFixture(t)
	wantOwner := []byte("ANV_TRUSTED_APPLICATION_FAILURE {\"kind\":\"anv-guarded-application-failure-1\",\"client_stage\":\"profile\",\"stderr_seen\":false,\"worker_stage\":\"unavailable\",\"guard_stage\":\"unavailable\"}\n")
	if !bytes.Equal(ta.FailureRecord(ownerFailure), wantOwner) {
		t.Fatal("producer owner canonical fixed-domain packet changed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	workerFailure := ta.Serve(ctx, ta.ConfigPath, workPlanNoRead{}, &bytes.Buffer{})
	wantWorker := []byte("ANV_TRUSTED_APPLICATION_WORKER_FAILURE {\"kind\":\"anv-guarded-application-worker-failure-1\",\"worker_stage\":\"worker-entry\",\"guard_stage\":\"unavailable\"}\n")
	if workerFailure == nil || !bytes.Equal(ta.WorkerFailureRecord(workerFailure), wantWorker) {
		t.Fatal("producer worker canonical fixed-domain packet changed")
	}
	ownerArgs := []string{"trusted-app-run", "private", "profile", "hash", "plan", "sig", "unlock"}
	workerArgs := []string{"trusted-app-worker", ta.ConfigPath}
	canary := "synthetic-private-path-argv-value-error-not-for-stderr"
	for _, item := range []struct {
		err    error
		args   []string
		other  []string
		record []byte
	}{{ownerFailure, ownerArgs, workerArgs, wantOwner}, {workerFailure, workerArgs, ownerArgs, wantWorker}} {
		// Even an outer raw cause and guard.Err must be discarded. Otherwise
		// main's old guard branch could render that raw cause after the hint.
		raw := errors.Join(fmt.Errorf("%s: %w", canary, item.err), fmt.Errorf("%s: %w", canary, guard.Err))
		closed := trustedApplicationFailure(raw)
		if !errors.Is(closed, ta.Err) || errors.Is(closed, guard.Err) || closed == errTrustedApplicationCheckedFalse || strings.Contains(closed.Error(), canary) {
			t.Fatal("raw cause or completion authority retained by diagnostic")
		}
		var stderr bytes.Buffer
		if !renderTrustedApplicationFailure(item.args, closed, &stderr) || !bytes.Equal(stderr.Bytes(), item.record) || stderr.Len() > ta.FailureRecordLimit || bytes.Contains(stderr.Bytes(), []byte(canary)) {
			t.Fatal("closed role-specific record framing/privacy")
		}
		if trustedApplicationFailure(closed) != closed {
			t.Fatal("validated diagnostic lost at second CLI normalization seam")
		}
		for _, args := range [][]string{item.other, {"trusted-app-plan"}, {"remote-worker", ta.ConfigPath}, {"trusted-app-worker", "/etc/anv/remote-worker.json"}, nil} {
			stderr.Reset()
			if renderTrustedApplicationFailure(args, closed, &stderr) || stderr.Len() != 0 {
				t.Fatal("diagnostic crossed role or old-command boundary")
			}
		}
	}
	for _, err := range []error{nil, ta.Err, guard.Err, errors.New(canary), errTrustedApplicationCheckedFalse} {
		var stderr bytes.Buffer
		if renderTrustedApplicationFailure(ownerArgs, err, &stderr) || stderr.Len() != 0 {
			t.Fatal("untyped/generic/checked-false became a refusal record")
		}
		if err != nil && trustedApplicationFailure(err) != ta.Err {
			t.Fatal("untyped backend error acquired a diagnostic/completion domain")
		}
	}
}

func TestTrustedApplicationCLIDiagnosticPropagationStaysFailureOnly(t *testing.T) {
	failure := trustedApplicationOwnerFailureFixture(t)
	f := newTrustedApplicationFixture(t)
	f.prepare(t)
	var stdout bytes.Buffer
	// Real owner preflight/reservation plus the private adapter seam verifies
	// propagation without another worker connection or selected-value intake.
	e := runTrustedApplicationUsing(context.Background(), f.runArgs, workPlanNoRead{}, &stdout, func(context.Context, string, string, *vault.ApplicationAttempt, string) (trustedApplicationCompleted, error) {
		return trustedApplicationCompleted{}, failure
	})
	if !errors.Is(e, ta.Err) || e == errTrustedApplicationCheckedFalse || stdout.Len() != 0 {
		t.Fatal("diagnostic-only backend refusal produced an application outcome")
	}
	var stderr bytes.Buffer
	if !renderTrustedApplicationFailure(f.runArgs, e, &stderr) || !bytes.Equal(stderr.Bytes(), ta.FailureRecord(failure)) {
		t.Fatal("diagnostic lost at executable owner failure boundary")
	}
	for _, mode := range []string{"partial", "error"} {
		var observed bytes.Buffer
		writer := trustedApplicationWriter{func(raw []byte) (int, error) {
			if mode == "error" {
				return 0, io.ErrClosedPipe
			}
			return observed.Write(raw[:1])
		}}
		if !renderTrustedApplicationFailure(f.runArgs, e, writer) || e == errTrustedApplicationCheckedFalse {
			t.Fatal("failed diagnostic write changed refusal classification")
		}
	}
}
