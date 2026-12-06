package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf16"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	ta "github.com/DaltonTheDeveloper/ANV/internal/trustedapplication"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
)

const trustedApplicationSucceeded = "guarded trusted application completed: succeeded; output discarded\n"
const trustedApplicationFailed = "guarded trusted application completed: failed; output discarded\n"

// Only the fully finalized false path below can return this private singleton.
// It is an owner outcome classification, never a guest numeric exit status.
var errTrustedApplicationCheckedFalse = errors.New("checked trusted application false outcome")

// Retain only the backend's validated fixed-code record, never an original
// error/cause/string. In particular this cannot carry or unwrap the private
// fully-finalized-false singleton, raw transport output or a guard error.
type trustedApplicationDiagnosticFailure struct {
	owner, worker []byte
}

func (*trustedApplicationDiagnosticFailure) Error() string { return ta.Err.Error() }
func (*trustedApplicationDiagnosticFailure) Unwrap() error { return ta.Err }

func trustedApplicationFailure(err error) error {
	if err == nil {
		return nil
	}
	if known, ok := err.(*trustedApplicationDiagnosticFailure); ok {
		return known
	}
	owner, worker := ta.FailureRecord(err), ta.WorkerFailureRecord(err)
	if len(owner) > ta.FailureRecordLimit || len(worker) > ta.FailureRecordLimit || len(owner) == 0 && len(worker) == 0 || len(owner) != 0 && len(worker) != 0 {
		return ta.Err
	}
	return &trustedApplicationDiagnosticFailure{bytes.Clone(owner), bytes.Clone(worker)}
}

// Records are emitted only for the matching new role. Recognition says only
// that a failure hint was available, never that a write or any action succeeded.
// A partial/broken diagnostic stays an exit1 refusal; no raw fallback is used.
func renderTrustedApplicationFailure(args []string, err error, out io.Writer) bool {
	known, ok := err.(*trustedApplicationDiagnosticFailure)
	if !ok || known == nil || out == nil {
		return false
	}
	var raw []byte
	switch {
	case len(args) == 7 && args[0] == "trusted-app-run":
		raw = known.owner
	case len(args) == 2 && args[0] == "trusted-app-worker" && args[1] == ta.ConfigPath:
		raw = known.worker
	}
	if len(raw) == 0 || len(raw) > ta.FailureRecordLimit {
		return false
	}
	_, _ = out.Write(raw)
	return true
}

// This private test seam preserves the real backend's opaque currentness fence.
// Production obtains both fields only from a checked trustedapplication.Outcome.
type trustedApplicationCompleted struct {
	succeeded bool
	current   func() bool
}

type trustedApplicationExecutor func(context.Context, string, string, *vault.ApplicationAttempt, string) (trustedApplicationCompleted, error)

func runTrustedApplication(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	return runTrustedApplicationUsing(ctx, args, in, out, func(ctx context.Context, profile, expected string, attempt *vault.ApplicationAttempt, unlock string) (trustedApplicationCompleted, error) {
		result, e := ta.Run(ctx, profile, expected, attempt, unlock)
		if e != nil {
			return trustedApplicationCompleted{}, trustedApplicationFailure(e)
		}
		return trustedApplicationCompleted{result.Succeeded(), result.Current}, nil
	})
}

func trustedApplicationOutput(ctx context.Context, out io.Writer, raw []byte) error {
	if ctx == nil || ctx.Err() != nil || out == nil {
		return ta.Err
	}
	n, e := out.Write(raw)
	if e != nil || n != len(raw) || ctx.Err() != nil {
		return ta.Err
	}
	return nil
}

// Plan/signature files reuse the native private-parent, exclusive-create and
// read/currentness primitives. A failed partial file is retained, never repaired
// or overwritten. There are no credentials or selected values in these files.
func createTrustedApplicationFile(ctx context.Context, name string, raw []byte, current func() bool) error {
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > aa.PublicLimit || current == nil || !current() {
		return ta.Err
	}
	r, parentID, e := agentAuthParent(name)
	if e != nil {
		return ta.Err
	}
	defer r.Close()
	if !agentAuthParentCurrent(name, parentID) || !current() || ctx.Err() != nil {
		return ta.Err
	}
	f, e := securefs.OpenRootFile(r, filepath.Base(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return ta.Err
	}
	id, ie := securefs.Identity(f)
	private := securefs.Private(f, false) && securefs.SingleLink(f)
	if ie != nil || !private {
		_ = f.Close()
		return ta.Err
	}
	n, we := f.Write(raw)
	se := f.Sync()
	private = securefs.Private(f, false) && securefs.SingleLink(f)
	ce := f.Close()
	if we != nil || n != len(raw) || se != nil || ce != nil || !private || securefs.SyncDirectory(r) != nil {
		return ta.Err
	}
	stored, e := readOnlineAgentFile(name, aa.PublicLimit)
	if e != nil {
		return ta.Err
	}
	defer clear(stored.raw)
	if stored.identity != id || !bytes.Equal(stored.raw, raw) || !agentAuthParentCurrent(name, parentID) || !securefs.PrivateRoot(r) || !current() || ctx.Err() != nil || r.Close() != nil {
		return ta.Err
	}
	return nil
}

func trustedApplicationTargetMatches(p aa.Plan, target ta.Target, profileSHA string) bool {
	return p.WorkerProfileSHA256 == profileSHA && p.Worker == target.Worker && p.Backend == target.Backend && p.Image == target.Image &&
		p.ManifestSHA256 == target.ManifestSHA256 && p.Root.AuthoritySHA256 == target.AuthoritySHA256 && aa.NamesAllowed(p.Keys, target.DataKeys)
}

// Only the owner review display is transformed. Canonical approval bytes and
// digests stay unchanged. ASCII-only JSON also avoids C1 continuation bytes in
// inherited terminal byte modes, and renders bidi/non-ASCII text explicitly.
func trustedApplicationReviewJSON(plan aa.Plan) ([]byte, error) {
	raw, e := json.MarshalIndent(plan, "", "  ")
	if e != nil {
		return nil, ta.Err
	}
	const digits = "0123456789abcdef"
	escape := func(out []byte, r rune) []byte {
		return append(out, '\\', 'u', digits[r>>12&15], digits[r>>8&15], digits[r>>4&15], digits[r&15])
	}
	out := make([]byte, 0, len(raw))
	for _, r := range string(raw) {
		if r < 0x7f {
			out = append(out, byte(r)) // JSON emits only its own LF layout as raw C0.
		} else if r <= 0xffff {
			out = escape(out, r)
		} else {
			high, low := utf16.EncodeRune(r)
			out = escape(escape(out, high), low)
		}
	}
	return out, nil
}

func runTrustedApplicationUsing(ctx context.Context, args []string, in io.Reader, out io.Writer, execute trustedApplicationExecutor) error {
	if ctx == nil || ctx.Err() != nil || len(args) == 0 {
		return ta.Err
	}
	switch args[0] {
	case "trusted-app-keygen":
		if len(args) != 2 || !onlineAgentPath(args[1]) {
			return ta.Err
		}
		public, e := ta.Keygen(args[1])
		if e != nil {
			return ta.Err
		}
		return trustedApplicationOutput(ctx, out, []byte(public))
	case "trusted-app-profile":
		if len(args) != 8 {
			return ta.Err
		}
		digest, e := ta.CreateProfile(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7])
		if e != nil {
			return ta.Err
		}
		return trustedApplicationOutput(ctx, out, []byte(digest+"\n"))
	case "trusted-app-describe", "trusted-app-worker":
		if len(args) != 2 || args[1] != ta.ConfigPath {
			return ta.Err
		}
		if args[0] == "trusted-app-worker" {
			return trustedApplicationFailure(ta.Serve(ctx, args[1], in, out))
		}
		raw, e := ta.Describe(ctx, args[1])
		if e != nil {
			return ta.Err
		}
		return trustedApplicationOutput(ctx, out, raw) // exact description bytes; no LF
	case "trusted-app-plan":
		return createTrustedApplicationPlan(ctx, args, out)
	case "trusted-app-review":
		if len(args) != 3 || !aa.Digest(args[2]) {
			return ta.Err
		}
		file, e := readOnlineAgentFile(args[1], aa.PublicLimit)
		if e != nil {
			return ta.Err
		}
		defer clear(file.raw)
		plan, e := aa.Decode(file.raw, time.Now())
		if e != nil || file.digest != args[2] {
			return ta.Err
		}
		// This is safely displayed public intent, never an environment-value dump.
		raw, e := trustedApplicationReviewJSON(plan)
		if e != nil || !file.current(aa.PublicLimit) {
			return ta.Err
		}
		return trustedApplicationOutput(ctx, out, append(raw, '\n'))
	case "trusted-app-approve":
		return approveTrustedApplicationPlan(ctx, args, out)
	case "trusted-app-run":
		return executeTrustedApplicationPlan(ctx, args, out, execute)
	}
	return ta.Err
}

func createTrustedApplicationPlan(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 9 || !onlineAgentPath(args[1]) || !onlineAgentPath(args[2]) || !aa.Digest(args[3]) || !onlineImage(args[4]) ||
		!aa.Digest(args[5]) || len(args[6]) > 16512 || !onlineAgentPath(args[7]) || !aa.ArgvValid(args[8:]) {
		return ta.Err
	}
	keys := strings.Split(args[6], ",")
	if !aa.NamesValid(keys) {
		return ta.Err
	}
	target, e := ta.ReadTarget(ctx, args[2], args[3])
	if e != nil || target.Image != args[4] || target.ManifestSHA256 != args[5] || !aa.NamesAllowed(keys, target.DataKeys) {
		return ta.Err
	}
	r, e := vault.PrivateRoot(args[1])
	if e != nil {
		return ta.Err
	}
	defer r.Close()
	binding, e := vault.ApplicationBinding(r)
	if e != nil || binding.AuthoritySHA256 != target.AuthoritySHA256 {
		return ta.Err
	}
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return ta.Err
	}
	plan := aa.Plan{Kind: aa.PlanKind, Version: 1, Root: binding, WorkerProfileSHA256: args[3], Worker: target.Worker,
		Backend: target.Backend, Image: target.Image, ManifestSHA256: target.ManifestSHA256, Profile: aa.Profile, Argv: append([]string(nil), args[8:]...),
		Keys: keys, Network: "none", Input: "none", Output: "discard", Artifacts: "none", ExpiresUnix: time.Now().Add(aa.MaxLifetime).Unix(), Nonce: hex.EncodeToString(nonce)}
	raw, e := json.Marshal(plan)
	if e != nil || !plan.Valid(time.Now()) || len(raw) > aa.PublicLimit {
		return ta.Err
	}
	current := func() bool {
		now, e := vault.ApplicationBinding(r)
		currentTarget, te := ta.ReadTarget(ctx, args[2], args[3])
		return e == nil && te == nil && now == binding && reflect.DeepEqual(currentTarget, target) && plan.Valid(time.Now()) && ctx.Err() == nil
	}
	if createTrustedApplicationFile(ctx, args[7], raw, current) != nil || r.Close() != nil {
		return ta.Err
	}
	return trustedApplicationOutput(ctx, out, []byte(aa.Hash(raw)+"\n"))
}

func approveTrustedApplicationPlan(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 5 || !onlineAgentPath(args[1]) || !onlineAgentPath(args[2]) || !aa.Digest(args[3]) || !onlineAgentPath(args[4]) {
		return ta.Err
	}
	file, e := readOnlineAgentFile(args[2], aa.PublicLimit)
	if e != nil {
		return ta.Err
	}
	defer clear(file.raw)
	plan, e := aa.Decode(file.raw, time.Now())
	if e != nil || file.digest != args[3] {
		return ta.Err
	}
	r, e := vault.PrivateRoot(args[1])
	if e != nil {
		return ta.Err
	}
	defer r.Close()
	sig, e := vault.SignApplication(r, file.raw, args[3])
	if e != nil {
		return ta.Err
	}
	defer clear(sig)
	current := func() bool {
		binding, e := vault.ApplicationBinding(r)
		return e == nil && binding == plan.Root && file.current(aa.PublicLimit) && plan.Valid(time.Now()) && ctx.Err() == nil
	}
	if createTrustedApplicationFile(ctx, args[4], sig, current) != nil || r.Close() != nil {
		return ta.Err
	}
	return trustedApplicationOutput(ctx, out, []byte(aa.Hash(sig)+"\n"))
}

func executeTrustedApplicationPlan(ctx context.Context, args []string, out io.Writer, execute trustedApplicationExecutor) error {
	if len(args) != 7 || execute == nil || !onlineAgentPath(args[1]) || !onlineAgentPath(args[2]) || !aa.Digest(args[3]) ||
		!onlineAgentPath(args[4]) || !onlineAgentPath(args[5]) || !onlineAgentPath(args[6]) {
		return ta.Err
	}
	// The unlock path is syntax only. Do not stat/open it or adapt --key-file;
	// only the backend's exact checked Ready path may resolve it once.
	planFile, e := readOnlineAgentFile(args[4], aa.PublicLimit)
	if e != nil {
		return ta.Err
	}
	defer clear(planFile.raw)
	sigFile, e := readOnlineAgentFile(args[5], 64)
	if e != nil || len(sigFile.raw) != 64 {
		return ta.Err
	}
	defer clear(sigFile.raw)
	plan, e := aa.Decode(planFile.raw, time.Now())
	if e != nil {
		return ta.Err
	}
	target, e := ta.ReadTarget(ctx, args[2], args[3])
	if e != nil || !trustedApplicationTargetMatches(plan, target, args[3]) {
		return ta.Err
	}
	r, e := vault.PrivateRoot(args[1])
	if e != nil {
		return ta.Err
	}
	defer r.Close()
	attempt, e := vault.ReserveApplication(r, planFile.raw, sigFile.raw)
	if e != nil || !planFile.current(aa.PublicLimit) || !sigFile.current(64) || ctx.Err() != nil {
		return ta.Err
	}
	// Reservation is deliberately spent even if connection/admission/intake or
	// cancellation later fails. This route never retries or refunds an attempt.
	completed, e := execute(ctx, args[2], args[3], attempt, args[6])
	if e != nil {
		return trustedApplicationFailure(e)
	}
	if completed.current == nil || ctx.Err() != nil {
		return ta.Err
	}
	current := func() bool {
		return completed.current() && attempt.Current() && planFile.current(aa.PublicLimit) && sigFile.current(64)
	}
	return finalizeTrustedApplication(ctx, completed.succeeded, out, current, r.Close)
}

// The private closer seam permits deterministic failure/cancellation controls.
// Current requires the original root alive; close is checked only after the
// post-output fence. Context is rechecked after close before minting a result.
func finalizeTrustedApplication(ctx context.Context, succeeded bool, out io.Writer, current func() bool, closeRoot func() error) error {
	if ctx == nil || ctx.Err() != nil || current == nil || closeRoot == nil || !current() || ctx.Err() != nil {
		return ta.Err
	}
	message := trustedApplicationFailed
	if succeeded {
		message = trustedApplicationSucceeded
	}
	if trustedApplicationOutput(ctx, out, []byte(message)) != nil || !current() || ctx.Err() != nil || closeRoot() != nil || ctx.Err() != nil {
		return ta.Err
	}
	if !succeeded {
		return errTrustedApplicationCheckedFalse
	}
	return nil
}
