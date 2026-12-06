package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
)

var version = "0.1.0-rc.1"

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && strings.HasPrefix(args[0], "trusted-app-") {
		return runTrustedApplication(ctx, args, in, out)
	}
	if len(args) > 0 && args[0] == "remote-agent-pty-worker" {
		return runAgentPTYWorker(ctx, args)
	}
	if len(args) > 0 && args[0] == "agent-auth-import" {
		return runAgentAuthImport(ctx, args, in, out)
	}
	if len(args) > 0 && args[0] == "--remote-worker" {
		if len(args) != 14 {
			return stage.Err
		}
		switch args[3] {
		case "agent-work":
			return runRemoteOnlineAgentWork(ctx, args[3:], out, args[1], args[2])
		case "agent-work-pty":
			return runRemoteOnlineAgentPTYWork(ctx, args[3:], in, out, args[1], args[2])
		default:
			return stage.Err
		}
	}
	if len(args) > 0 && args[0] == "agent-profile" {
		return runOnlineAgentProfile(ctx, args, out)
	}
	if len(args) > 0 && args[0] == "agent-profile-pty" {
		return runOnlineAgentPTYProfile(ctx, args, out)
	}
	if len(args) > 0 && (args[0] == "remote-keygen" || args[0] == "remote-describe" || args[0] == "remote-profile" || args[0] == "remote-check" || args[0] == "remote-work" || args[0] == "remote-worker") {
		return runRemoteWork(ctx, args, in, out)
	}
	if len(args) > 0 && (args[0] == "work-plan" || args[0] == "work-plan-check" || args[0] == "work-run") {
		return runOwnerWorkPlan(ctx, args, in, out)
	}
	state, profile := "", ""
	for len(args) > 0 && (args[0] == "--runtime-state" || args[0] == "--podman-profile") {
		if len(args) < 2 || args[1] == "" {
			return guard.Err
		}
		if args[0] == "--runtime-state" {
			if state != "" {
				return guard.Err
			}
			state = args[1]
		} else {
			if profile != "" {
				return guard.Err
			}
			profile = args[1]
		}
		args = args[2:]
	}
	if profile != "" {
		if state == "" || len(args) == 0 || (!isWorkChanges(args[0]) && args[0] != "work-recover" && args[0] != "backend-check-changes") || guard.CheckPodmanOwnerPlatform() != nil {
			return guard.Err
		}
		if args[0] == "backend-check-changes" {
			return runPodmanCapabilityCheck(ctx, args, state, profile, out, guard.CheckPodmanChanges)
		}
		if args[0] == "work-recover" {
			return runPodmanCleanupRecovery(ctx, args, state, profile, out, guard.RecoverPodmanCleanupWithState)
		}
		return runWorkChangesUsing(ctx, args, in, out, state, invokePodmanChangesWork(profile))
	}
	if len(args) > 0 && args[0] == "agent-work" {
		return runOnlineAgentWork(ctx, args, out, state)
	}
	if state != "" {
		if len(args) == 0 || args[0] != "work" && args[0] != "project-work" && args[0] != "work-pty" && args[0] != "project-work-pty" && !isWorkChanges(args[0]) {
			return guard.Err
		}
	}
	return runWithState(ctx, args, in, out, state)
}

func runWithState(ctx context.Context, args []string, in io.Reader, out io.Writer, state string) error {
	if len(args) >= 2 && args[0] == "--key-file" {
		oldPath := args[1]
		args = args[2:]
		newPath := ""
		if len(args) >= 2 && args[0] == "--new-key-file" {
			newPath = args[1]
			args = args[2:]
		}
		if len(args) == 0 {
			return vault.Err
		}
		switch args[0] {
		case "import", "migrate", "migrate-many", "project-stage", "list", "doctor", "refs", "backup", "trusted-run", "rotate", "recover":
		default:
			return vault.Err
		}
		pair := args[0] == "rotate" || args[0] == "recover"
		if pair != (newPath != "") {
			return vault.Err
		}
		source := ""
		if args[0] == "migrate" || args[0] == "migrate-many" {
			if len(args) < 2 || args[1] == "" || args[0] == "migrate" && len(args) != 5 || args[0] == "migrate-many" && (len(args) < 6 || len(args) > 20) {
				return vault.Err
			}
			source = args[1]
		} else if args[0] == "project-stage" {
			if len(args) < 5 || args[2] == "" {
				return vault.Err
			}
			source = args[2]
		}
		var key []byte
		var e error
		if source != "" {
			key, e = vault.KeyFileForSource(oldPath, source)
		} else {
			key, e = vault.KeyFile(oldPath)
		}
		if e != nil {
			return e
		}
		defer clear(key)
		if pair {
			next, e := vault.KeyFile(newPath)
			if e != nil {
				return e
			}
			defer clear(next)
			combined := append(append([]byte{}, key...), next...)
			defer clear(combined)
			return run(ctx, args, bytes.NewReader(combined), out)
		}
		return run(ctx, args, bytes.NewReader(key), out)
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		_, e := io.WriteString(out, `ANV - Access, Not Values (experimental)
Commands:
  keygen NEW_PRIVATE_KEY_FILE
  vault-init NEW_PRIVATE_DIRECTORY
  runtime-init NEW_PRIVATE_RUNTIME_STATE
  app-stage PRIVATE_NATIVE_BINARY NEW_PRIVATE_BUNDLE (copy only; no execution or credentials)
  app-check PRIVATE_BUNDLE EXPECTED_BUNDLE_DIGEST     (check only; no execution or credentials)
  trusted-app-keygen NEW_PRIVATE_TRANSPORT_KEY
  trusted-app-profile NEW_PROFILE KEY ADDRESS USER HOST_KEY DESCRIPTION DESCRIPTION_DIGEST
  trusted-app-describe /etc/anv-application/worker.json (administrator public identities only)
  trusted-app-worker /etc/anv-application/worker.json   (separate restricted root Linux service)
  trusted-app-plan PRIVATE APP_PROFILE PROFILE_DIGEST IMAGE_SHA256 MANIFEST_DIGEST SORTED_KEY_CSV NEW_PLAN /application [args...]
  trusted-app-review PLAN EXPECTED_PLAN_DIGEST         (public intent only; no unlock or connection)
  trusted-app-approve PRIVATE PLAN REVIEW_DIGEST NEW_SIGNATURE
  trusted-app-run PRIVATE APP_PROFILE PROFILE_DIGEST PLAN SIGNATURE PRIVATE_UNLOCK_KEYFILE
                                             (one-use guarded selected environment; unlock only after Ready; offline, no stdin, output discarded)
                                             (exit 0: succeeded; 2: finalized checked false; 1: refused/unknown; never a guest exit code)
  remote-keygen NEW_PRIVATE_TRANSPORT_KEY     (separate SSH transport public key on stdout)
  remote-describe /etc/anv/remote-worker.json  (administrator public identities; no capability grant)
  remote-profile NEW_PROFILE KEY ADDRESS USER HOST_KEY DESCRIPTION DESCRIPTION_DIGEST
  remote-check PRIVATE_PROFILE PROFILE_DIGEST IMAGE_SHA256 (source-free trusted Linux worker check)
  remote-work PRIVATE_PROFILE PROFILE_DIGEST project-work-changes [exact existing arguments...]
                                             (experimental finite signed public projection; no owner stdin)
  agent-profile NEW_PRIVATE_PROFILE codex AUTH_FILE AUTH_DIGEST POLICY_FILE POLICY_DIGEST IMAGE_SHA256 TASK --separate-limited-account
  agent-profile-pty NEW_PRIVATE_PROFILE codex AUTH_FILE AUTH_DIGEST POLICY_FILE POLICY_DIGEST IMAGE_SHA256 TASK --separate-limited-account
                                             (explicit interactive profile; finite profiles and finite saved plans do not authorize a terminal)
  agent-auth-import NEW_PRIVATE_AUTH_FILE --stdin --separate-limited-account
                                             (dedicated single-consumer pipe only; 30s EOF deadline; one optional LF/CRLF; prints only SHA256)
                                             (owner asserts a separate limited Codex account; no account-provenance check; no overwrite)
                                             (macOS restores dedicated pipe flags on normal exit; abrupt termination may retain nonblocking mode)
  --runtime-state PRIVATE_STATE agent-work PROFILE PROFILE_DIGEST project-work-changes OWNER_PUBLIC SNAPSHOT SNAPSHOT_DIGEST IMAGE_SHA256 CHANGE_PLAN PLAN_DIGEST NEW_PATCH
                                             (explicit direct-online Codex; separate limited provider auth; no project credentials)
  --remote-worker REMOTE_PROFILE REMOTE_DIGEST agent-work [exact existing agent-work arguments...]
                                             (pinned shared Linux worker; provider auth only after explicit online capability)
  --remote-worker REMOTE_PROFILE REMOTE_DIGEST agent-work-pty PROFILE PROFILE_DIGEST project-work-changes-pty OWNER_PUBLIC SNAPSHOT SNAPSHOT_DIGEST IMAGE_SHA256 CHANGE_PLAN PLAN_DIGEST NEW_PATCH
                                             (foreground native owner terminal; pinned shared Linux worker; separate interactive profile/wrapper)
                                             (filtered live display; checked restoration before patch; Docker guest exit status unverified)
  backend-recover PRIVATE_RUNTIME_STATE TRANSACTION (offline workspace cleanup)
  podman-service-init NEW_PRIVATE_PROFILE     (explicit rootful Linux operator)
  podman-service PRIVATE_PROFILE              (foreground controlled service only)
  podman-service-check PRIVATE_PROFILE        (authenticated read-only service check)
  import INPUT PRIVATE_DIRECTORY PUBLIC_ANV   (32 raw key bytes on stdin)
  migrate SOURCE_ROOT ORIGINAL_RELATIVE NEW_PRIVATE NEW_PUBLIC_ANV (key on stdin)
  migrate-many SOURCE_ROOT NEW_PRIVATE NEW_PUBLIC_ANV FILE FILE [FILE...] (key on stdin)
  project-stage PRIVATE SOURCE_ROOT NEW_SNAPSHOT FILE [FILE...] (key on stdin)
  project-work OWNER_PUBLIC SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...]
  project-work-pty OWNER_PUBLIC SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...]
  list PRIVATE_DIRECTORY                     (32 raw key bytes on stdin)
  doctor PRIVATE_DIRECTORY                   (32 raw key bytes on stdin)
  refs PRIVATE_DIRECTORY NEW_PUBLIC_ANV       (32 raw key bytes on stdin)
  backup PRIVATE_DIRECTORY NEW_BACKUP_DIR     (32 raw key bytes on stdin)
  rotate PRIVATE_DIRECTORY NEW_PRIVATE NEW_PUBLIC_ANV (old+new 32-byte keys on stdin)
  recover BACKUP_DIRECTORY NEW_PRIVATE NEW_PUBLIC_ANV (backup+new keys on stdin)
  stage SOURCE NEW_SNAPSHOT FILE [FILE...]     (legacy explicit selection)
  export SNAPSHOT EDITED EXPECTED_DIGEST NEW_PATCH
  change-plan SNAPSHOT DIGEST NEW_PLAN CREATE_CSV DELETE_CSV
  project-change-plan OWNER_PUBLIC SNAPSHOT DIGEST NEW_PLAN CREATE_CSV DELETE_CSV
  export-changes SNAPSHOT EDITED DIGEST PLAN PLAN_DIGEST NEW_PATCH
  project-export-changes OWNER_PUBLIC SNAPSHOT EDITED DIGEST PLAN PLAN_DIGEST NEW_PATCH
  guard IMAGE_SHA256 /absolute/program [args...]
  backend-check IMAGE_SHA256                  (synthetic Linux Docker check)
  backend-check-changes IMAGE_SHA256          (synthetic native-root check; Podman requires profile/runtime state)
  work SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...] (legacy)
  work-pty SNAPSHOT DIGEST IMAGE_SHA256 NEW_PATCH /program [args...] (legacy PTY session)
  work-changes SNAPSHOT DIGEST IMAGE_SHA256 PLAN PLAN_DIGEST NEW_PATCH /program [args...]
  work-changes-pty SNAPSHOT DIGEST IMAGE_SHA256 PLAN PLAN_DIGEST NEW_PATCH /program [args...]
  project-work-changes OWNER_PUBLIC SNAPSHOT DIGEST IMAGE_SHA256 PLAN PLAN_DIGEST NEW_PATCH /program [args...]
  project-work-changes-pty OWNER_PUBLIC SNAPSHOT DIGEST IMAGE_SHA256 PLAN PLAN_DIGEST NEW_PATCH /program [args...]
  work-plan NEW_OWNER_PLAN [runtime options] WORK_CHANGES_COMMAND [exact existing arguments...]
  work-plan NEW_OWNER_PLAN --remote-worker PROFILE DIGEST agent-work [exact existing arguments...]
                                             (public online intent only; no auth/profile reads or connection while saving)
  work-plan NEW_OWNER_PLAN --remote-worker PROFILE DIGEST agent-work-pty [exact existing interactive arguments...]
                                             (distinct interactive intent; work-run requires the current native terminal and interactive profile)
  work-plan-check OWNER_PLAN EXPECTED_PLAN_DIGEST (offline public-input check only; online plans refuse)
  work-run OWNER_PLAN EXPECTED_PLAN_DIGEST   (revalidate and run the saved offline or pinned remote online command)
  --runtime-state STATE --podman-profile PROFILE work-changes-pty ...
                                             (experimental native rootful Linux; retained cancellation, no automatic recovery)
  --runtime-state STATE --podman-profile PROFILE work-changes ...
                                             (experimental finite owner; empty guest stdin, captured output after cleanup)
  --runtime-state STATE --podman-profile PROFILE work-recover IMAGE_SHA256 TRANSACTION
                                             (cleanup only; complete unspent normal-work seal required; no result recovered)
  owner-init PRIVATE_DIRECTORY
  plan IMAGE_SHA256 MANIFEST_DIGEST KEY_CSV NEW_PLAN /program [args...]
  approve PRIVATE_DIRECTORY PLAN REVIEW_DIGEST NEW_SIGNATURE
  trusted-run PRIVATE_DIRECTORY PLAN SIGNATURE (32 raw key bytes on stdin)
  version
Owner commands must execute outside the agent. Default guarded runtimes require Linux Docker.
Reviewed sandbox changes require native rootful Linux; Docker uses its protected default layout, with no automatic elevation.
Owner input may use --key-file PATH before the command; rotate/recover also require --new-key-file PATH.
Work commands may use --runtime-state PRIVATE_RUNTIME_STATE before the command for crash records.
Docker PTY requires foreground stdin/stdout and leaves guest status unverified.
Explicit experimental Podman owner PTY verifies status; Ctrl-P/Ctrl-Q refuses without a patch and may retain resources, as can cancellation; no automatic recovery.
Explicit Podman finite work-changes/project-work-changes never read owner stdin; use program arguments for the task. Verified guest statuses 1-124 can save a valid review patch; ANV exits 1.
Genuinely terminal finite/PTY statuses 125-255 remain refused; exact cleanup can complete without files, status or patch. Live PTY bytes already shown cannot be recalled. Active/unknown outcomes gain no cleanup grant.
Explicit Podman work-recover never reads owner stdin; active/cancelled/unknown work, spent seals and begun deletions remain ineligible. Keep the selected profile and state on refusal.
Finite captured guest output is untrusted and may be displayed before final signer/snapshot/plan revalidation. Output failure withholds the patch; already displayed bytes cannot be recalled.
Change plans use '-' for empty lists and require review of text-100644 mode conventions.
Work plans store public arguments only and require absolute owner paths; retain their digest separately outside the agent. They grant no cached authority; every run repeats the existing checks. Do not put credentials in arguments.
Export-changes reads a separate quiescent owner-controlled copy; it does not run an agent or apply patches.
Use synthetic data until release gates and independent review are satisfied.
`)
		return e
	}
	if len(args) == 2 && args[0] == "runtime-init" {
		if e := guard.InitRuntimeState(args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "owner-private runtime state initialized; keep outside agent inputs")
		return e
	}
	if len(args) == 2 && args[0] == "podman-service-init" {
		if e := guard.InitPodmanService(ctx, args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "private rootful Podman provision created; experimental owner PTY requires explicit profile/runtime state; full backend qualification incomplete")
		return e
	}
	if len(args) == 2 && args[0] == "podman-service" {
		return guard.ServePodman(ctx, args[1], out)
	}
	if len(args) == 2 && args[0] == "podman-service-check" {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if e := guard.CheckPodmanService(ctx, args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "authenticated controlled Podman service check passed; full backend qualification incomplete")
		return e
	}
	if len(args) == 3 && args[0] == "backend-recover" {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if e := guard.RecoverWorkspace(ctx, args[1], args[2]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "exact offline workspace resources observed absent; record retained")
		return e
	}
	if len(args) == 2 && args[0] == "vault-init" {
		if e := securefs.MkdirPrivate(args[1]); e != nil {
			return vault.Err
		}
		_, e := fmt.Fprintln(out, "private vault directory initialized")
		return e
	}
	if len(args) == 2 && args[0] == "keygen" {
		if e := vault.GenerateKeyFile(args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "owner-private random key file created; keep it separate from backups")
		return e
	}
	if len(args) == 1 && args[0] == "version" {
		_, e := fmt.Fprintln(out, "anv "+version+" (experimental; see RELEASE_GATE.json)")
		return e
	}
	if len(args) == 5 && args[0] == "migrate" {
		key, e := vault.Key(in)
		if e != nil {
			return e
		}
		defer clear(key)
		if e = vault.Migrate(ctx, args[1], args[2], args[3], args[4], key); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "migration complete; original unchanged; use project-stage/project-work for isolated agents")
		return e
	}
	if len(args) >= 6 && len(args) <= 20 && args[0] == "migrate-many" {
		key, e := vault.Key(in)
		if e != nil {
			return e
		}
		defer clear(key)
		if e = vault.MigrateMany(ctx, args[1], args[4:], args[2], args[3], key); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "migration complete; all originals unchanged; use project-stage/project-work for isolated agents")
		return e
	}
	if len(args) >= 5 && args[0] == "project-stage" {
		key, e := vault.Key(in)
		if e != nil {
			return e
		}
		defer clear(key)
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		policy, e := vault.NewProjection(r, key)
		if e != nil {
			return e
		}
		digest, e := stage.CreateProjected(args[2], args[3], args[4:], policy)
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, digest)
		return e
	}
	if len(args) >= 6 && args[0] == "plan" {
		keys := strings.Split(args[3], ",")
		sort.Strings(keys)
		nonce := make([]byte, 32)
		if _, e := rand.Read(nonce); e != nil {
			return vault.Err
		}
		p := approval.Plan{Version: 1, Image: args[1], Manifest: args[2], Keys: keys, Network: "none", Argv: args[5:], Expires: time.Now().Add(15 * time.Minute).Unix(), Nonce: hex.EncodeToString(nonce)}
		data, e := json.Marshal(p)
		if e != nil {
			return vault.Err
		}
		if _, e = approval.Decode(data, time.Now()); e != nil {
			return e
		}
		if e = writeNew(args[4], data); e != nil {
			return e
		}
		h := sha256.Sum256(data)
		_, e = fmt.Fprintln(out, hex.EncodeToString(h[:]))
		return e
	}
	if len(args) == 2 && args[0] == "owner-init" {
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		if e = vault.InitOwner(r); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "owner authority initialized")
		return e
	}
	if len(args) == 5 && args[0] == "approve" {
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		data, e := readPlan(args[2])
		if e != nil {
			return e
		}
		sig, e := vault.SignPlan(r, data, args[3])
		if e != nil {
			return e
		}
		if e = writeNew(args[4], sig); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "exact plan approved")
		return e
	}
	if len(args) == 4 && args[0] == "trusted-run" {
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		data, e := readPlan(args[2])
		if e != nil {
			return e
		}
		sig, e := readPlan(args[3])
		if e != nil {
			return e
		}
		v, e := vault.Authorize(r, data, sig)
		if e != nil {
			return e
		}
		k, e := vault.Key(in)
		if e != nil {
			return e
		}
		defer clear(k)
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if e = vault.Use(r, k, v, func(selected map[string]string) error { return guard.Trusted(ctx, v, selected) }); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "trusted run completed")
		return e
	}
	if len(args) > 0 && (args[0] == "app-stage" || args[0] == "app-check") {
		return runNativeApplicationBundle(ctx, args, out)
	}
	if len(args) > 0 && isWorkChanges(args[0]) {
		return runWorkChanges(ctx, args, in, out, state)
	}
	if len(args) >= 6 && (args[0] == "work" || args[0] == "work-pty") || len(args) >= 7 && (args[0] == "project-work" || args[0] == "project-work-pty") {
		pty := args[0] == "work-pty" || args[0] == "project-work-pty"
		load := stage.Load
		if args[0] == "project-work" || args[0] == "project-work-pty" {
			pub, e := readPlan(args[1])
			if e != nil || len(pub) != ed25519.PublicKeySize {
				return vault.Err
			}
			// Public verification input is read only by the host supervisor. It
			// is neither an unlock key nor copied into the agent environment.
			load = func(snapshot, digest string) (*stage.Snapshot, error) {
				return stage.LoadProjected(snapshot, digest, ed25519.PublicKey(pub))
			}
			args = append([]string{"work"}, args[2:]...)
		}
		baseline, e := load(args[1], args[2])
		if e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		var edited map[string][]byte
		var agentStatus int
		if pty {
			result, e := guard.WorkPTYWithState(ctx, state, args[3], baseline.Files(), args[5:], in, out, os.Stderr)
			if e != nil {
				return e
			}
			edited = result.Files
		} else {
			result, e := guard.WorkWithState(ctx, state, args[3], baseline.Files(), args[5:], in, out, os.Stderr)
			if e != nil {
				return e
			}
			edited, agentStatus = result.Files, result.ExitCode
		}
		// Revalidate the retained baseline before exporting any patch.
		baseline, e = load(args[1], args[2])
		if e != nil {
			return e
		}
		patch, e := baseline.Patch(edited)
		if e != nil {
			return e
		}
		if e = writeNew(args[4], patch); e != nil {
			return e
		}
		if pty {
			_, e = fmt.Fprintln(out, "PTY session ended; patch exported for review (guest exit status unverified)")
			return e
		}
		if _, e = fmt.Fprintf(out, "patch exported for review (agent exit status %d)\n", agentStatus); e != nil {
			return e
		}
		if agentStatus != 0 {
			return guard.ErrAgentExit
		}
		return nil
	}
	if len(args) >= 3 && args[0] == "guard" {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		return guard.Run(ctx, args[1], args[2:], out, os.Stderr)
	}
	if len(args) == 2 && args[0] == "backend-check-changes" {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if e := guard.CheckChanges(ctx, args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "native Linux Docker reviewed workspace capability/cleanup check passed; synthetic data only")
		return e
	}
	if len(args) == 2 && args[0] == "backend-check" {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		if e := guard.Check(ctx, args[1]); e != nil {
			return e
		}
		_, e := fmt.Fprintln(out, "Linux Docker offline workspace check passed; no project data or credentials used")
		return e
	}

	if len(args) > 0 && (args[0] == "change-plan" || args[0] == "project-change-plan" || args[0] == "export-changes" || args[0] == "project-export-changes") {
		return runChanges(ctx, args, out)
	}
	if len(args) >= 4 && args[0] == "stage" {
		digest, e := stage.Create(args[1], args[2], args[3:])
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, digest)
		return e
	}
	if len(args) == 5 && args[0] == "export" {
		patch, e := stage.Export(args[1], args[2], args[3])
		if e != nil {
			return e
		}
		f, e := securefs.OpenFile(args[4], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return vault.Err
		}
		_, e = f.Write(patch)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil || ce != nil {
			return vault.Err
		}
		_, e = fmt.Fprintln(out, "patch exported for review")
		return e
	}
	if len(args) < 2 {
		return vault.Err
	}
	if (args[0] == "backup" || args[0] == "refs") && len(args) == 3 {
		key, e := vault.Key(in)
		if e != nil {
			return e
		}
		defer clear(key)
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		if args[0] == "backup" {
			if e = vault.Backup(r, key, args[2]); e != nil {
				return e
			}
			_, e = fmt.Fprintln(out, "encrypted backup created; keep its unlock key separately")
			return e
		}
		refs, e := vault.Public(r, key)
		if e != nil {
			return e
		}
		if e = writeNew(args[2], []byte(refs)); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "inert references created")
		return e
	}
	if (args[0] == "rotate" || args[0] == "recover") && len(args) == 4 {
		keys, e := io.ReadAll(io.LimitReader(in, 65))
		if e != nil || len(keys) != 64 {
			return vault.Err
		}
		defer clear(keys)
		r, e := vault.PrivateRoot(args[1])
		if e != nil {
			return e
		}
		defer r.Close()
		refs, e := vault.Generation(r, keys[:32], keys[32:], args[2], args[0] == "recover")
		if e != nil {
			return e
		}
		if e = writeNew(args[3], []byte(refs)); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "new private generation and signing authority created; originals retained")
		return e
	}
	if args[0] != "import" && args[0] != "list" && args[0] != "doctor" {
		return vault.Err
	}
	if (args[0] == "import" && len(args) != 4) || (args[0] != "import" && len(args) != 2) {
		return vault.Err
	}
	k, e := vault.Key(in)
	if e != nil {
		return vault.Err
	}
	defer clear(k)
	dir := args[1]
	if args[0] == "import" {
		dir = args[2]
	}
	r, e := vault.PrivateRoot(dir)
	if e != nil {
		return vault.Err
	}
	defer r.Close()
	if args[0] == "import" {
		f, e := securefs.OpenFile(args[1], os.O_RDONLY, 0)
		if e != nil {
			return vault.Err
		}
		fi, e := f.Stat()
		if e != nil || !fi.Mode().IsRegular() || fi.Size() > 1048576 {
			f.Close()
			return vault.Err
		}
		p, e := io.ReadAll(io.LimitReader(f, 1048577))
		f.Close()
		if e != nil || len(p) > 1048576 {
			return vault.Err
		}
		defer clear(p)
		refs, e := vault.Import(r, k, p)
		if e != nil {
			return vault.Err
		}
		pub, e := securefs.OpenFile(args[3], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			return vault.Err
		}
		_, e = io.WriteString(pub, refs)
		if e == nil {
			e = pub.Sync()
		}
		ce := pub.Close()
		if e != nil || ce != nil {
			return vault.Err
		}
		_, e = fmt.Fprintln(out, "imported")
		return e
	}
	names, e := vault.Names(r, k)
	if e != nil {
		return vault.Err
	}
	if args[0] == "doctor" {
		_, e = fmt.Fprintln(out, "vault: ok")
		return e
	}
	for _, n := range names {
		if _, e = fmt.Fprintln(out, n); e != nil {
			return e
		}
	}
	return nil
}

// Only the fixed worker invocation gains a closed failure-only stderr record.
// The existing generic error line is retained verbatim in the same write.
func renderRemoteWorkerRefusal(args []string, err error, out io.Writer) bool {
	if len(args) != 2 || args[0] != "remote-worker" || args[1] != "/etc/anv/remote-worker.json" {
		return false
	}
	record := remotework.WorkerFailureRecord(err)
	if len(record) == 0 {
		return false
	}
	_, _ = out.Write(append(record, []byte("ANV: "+err.Error()+"\n")...))
	return true
}

func main() {
	// Keep the process alive through bounded container cleanup on ordinary
	// shutdown. An uncatchable kill or host/daemon failure still needs recovery.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if e := run(ctx, os.Args[1:], os.Stdin, os.Stdout); e != nil {
		if e == errTrustedApplicationCheckedFalse {
			os.Exit(2)
		}
		if renderTrustedApplicationFailure(os.Args[1:], e, os.Stderr) && os.Args[1] == "trusted-app-worker" {
			os.Exit(1)
		}
		var verified *verifiedPTYExit
		if errors.As(e, &verified) && verified.status > 0 && verified.status < 125 {
			os.Exit(verified.status)
		}
		if errors.Is(e, guard.ErrAgentExit) {
			os.Exit(1)
		}
		var retained *guard.PodmanWorkRefusal
		if errors.Is(e, guard.Err) || errors.As(e, &retained) || errors.Is(e, remotework.Err) {
			if !renderRemoteWorkerRefusal(os.Args[1:], e, os.Stderr) {
				fmt.Fprintln(os.Stderr, "ANV:", e)
			}
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "ANV: operation refused (invalid input, permissions, or incomplete feature)")
		os.Exit(1)
	}
}

func readPlan(path string) ([]byte, error) {
	f, e := securefs.OpenFile(path, os.O_RDONLY, 0)
	if e != nil {
		return nil, vault.Err
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 65536 {
		return nil, vault.Err
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(b) > 65536 {
		return nil, vault.Err
	}
	return b, nil
}
func writeNew(path string, b []byte) error {
	f, e := securefs.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return vault.Err
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return vault.Err
	}
	return nil
}
