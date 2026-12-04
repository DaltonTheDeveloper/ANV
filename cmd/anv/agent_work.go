package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

const onlineAgentProfileKind = "anv-online-codex-profile-1"
const separateAgentAuthPurpose = "separate-limited-agent-account"
const codexAgentEntrypoint = "/usr/local/libexec/anv-codex-agent"

// Provider authentication is deliberately available to the selected agent. It
// must belong to a separate limited account; it is never a project vault input.
type onlineAgentProfile struct {
	Kind         string `json:"kind"`
	Agent        string `json:"agent"`
	AuthPurpose  string `json:"auth_purpose"`
	AuthFile     string `json:"auth_file"`
	AuthSHA256   string `json:"auth_sha256"`
	PolicyFile   string `json:"policy_file"`
	PolicySHA256 string `json:"policy_sha256"`
	Image        string `json:"image"`
	Task         string `json:"task"`
}

type onlineAgentFile struct {
	name, identity, digest string
	raw                    []byte
}

func onlineAgentPath(name string) bool {
	return ownerWorkPath(name) && filepath.Clean(name) == name
}

func onlineImage(value string) bool {
	return strings.HasPrefix(value, "sha256:") && canonicalWorkDigest(strings.TrimPrefix(value, "sha256:"))
}

func (p onlineAgentProfile) valid() bool {
	return p.validFor(onlineAgentProfileKind)
}

func (p onlineAgentProfile) validFor(kind string) bool {
	task := strings.TrimSpace(p.Task)
	return (kind == onlineAgentProfileKind || kind == onlineAgentPTYProfileKind) && p.Kind == kind && p.Agent == "codex" && p.AuthPurpose == separateAgentAuthPurpose &&
		onlineAgentPath(p.AuthFile) && onlineAgentPath(p.PolicyFile) && canonicalWorkDigest(p.AuthSHA256) && canonicalWorkDigest(p.PolicySHA256) &&
		onlineImage(p.Image) && len(p.Task) > 0 && len(p.Task) <= 12000 && utf8.ValidString(p.Task) && task != "" && task != "ANV_ONLINE_CAPABILITY" && task != "ANV_ONLINE_TTY_CAPABILITY" && !strings.ContainsRune(p.Task, 0)
}

// Files are bounded native-owner-private inputs. The same-name identity check
// detects ordinary replacement; hostile same-owner mutation remains outside the
// trusted owner namespace boundary, as for existing owner plans/profiles.
func readOnlineAgentFile(name string, limit int) (onlineAgentFile, error) {
	if !onlineAgentPath(name) {
		return onlineAgentFile{}, stage.Err
	}
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return onlineAgentFile{}, stage.Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return onlineAgentFile{}, stage.Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil {
		return onlineAgentFile{}, stage.Err
	}
	f, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return onlineAgentFile{}, stage.Err
	}
	before, se := f.Stat()
	identity, ie := securefs.Identity(f)
	if se != nil || ie != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > int64(limit) || !securefs.Private(f, false) || !securefs.SingleLink(f) {
		_ = f.Close()
		return onlineAgentFile{}, stage.Err
	}
	raw, re := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	after, ae := f.Stat()
	stillPrivate := securefs.Private(f, false)
	closed = f.Close()
	if re != nil || ae != nil || closed != nil || !stillPrivate || len(raw) > limit || int64(len(raw)) != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		clear(raw)
		return onlineAgentFile{}, stage.Err
	}
	current, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		clear(raw)
		return onlineAgentFile{}, stage.Err
	}
	currentID, e := securefs.Identity(current)
	closed = current.Close()
	if e != nil || closed != nil || currentID != identity {
		clear(raw)
		return onlineAgentFile{}, stage.Err
	}
	h := sha256.Sum256(raw)
	return onlineAgentFile{name, identity, hex.EncodeToString(h[:]), raw}, nil
}

func (f onlineAgentFile) current(limit int) bool {
	now, e := readOnlineAgentFile(f.name, limit)
	if e != nil {
		return false
	}
	defer clear(now.raw)
	return now.identity == f.identity && now.digest == f.digest
}

func decodeOnlineAgentProfile(raw []byte, expected string) (onlineAgentProfile, error) {
	return decodeOnlineAgentProfileForKind(raw, expected, onlineAgentProfileKind)
}

func decodeOnlineAgentProfileForKind(raw []byte, expected, kind string) (onlineAgentProfile, error) {
	var p onlineAgentProfile
	h := sha256.Sum256(raw)
	if len(raw) == 0 || len(raw) > 65536 || !canonicalWorkDigest(expected) || hex.EncodeToString(h[:]) != expected {
		return p, stage.Err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !p.validFor(kind) {
		return onlineAgentProfile{}, stage.Err
	}
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(raw, canonical) {
		return onlineAgentProfile{}, stage.Err
	}
	return p, nil
}

func readOnlineAgentPolicy(p onlineAgentProfile) (policy guard.OnlinePolicy, policyFile onlineAgentFile, err error) {
	policyFile, err = readOnlineAgentFile(p.PolicyFile, 65536)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			clear(policyFile.raw)
		}
	}()
	if policyFile.digest != p.PolicySHA256 {
		err = stage.Err
		return
	}
	d := json.NewDecoder(bytes.NewReader(policyFile.raw))
	d.DisallowUnknownFields()
	if d.Decode(&policy) != nil {
		err = stage.Err
		return
	}
	canonical, e := json.Marshal(policy)
	if e != nil || !bytes.Equal(canonical, policyFile.raw) || guard.ValidateOnlinePolicy(policy) != nil {
		err = stage.Err
		return
	}
	return
}

func readOnlineAgentAuth(p onlineAgentProfile) (auth onlineAgentFile, err error) {
	auth, err = readOnlineAgentFile(p.AuthFile, 16384)
	if err != nil {
		return
	}
	defer func() {
		if err != nil {
			clear(auth.raw)
		}
	}()
	if auth.digest != p.AuthSHA256 {
		err = stage.Err
		return
	}
	if guard.ValidateLimitedProviderAuth(guard.LimitedProviderAuth{Purpose: separateAgentAuthPurpose, Provider: "openai-codex", Token: auth.raw}) != nil {
		err = stage.Err
		return
	}
	if bytes.Contains([]byte(p.Task), auth.raw) {
		err = stage.Err
		return
	}
	return
}

func readOnlineAgentInputs(p onlineAgentProfile) (policy guard.OnlinePolicy, policyFile, auth onlineAgentFile, err error) {
	policy, policyFile, err = readOnlineAgentPolicy(p)
	if err != nil {
		return
	}
	auth, err = readOnlineAgentAuth(p)
	if err != nil {
		clear(policyFile.raw)
	}
	return
}

func writeOnlineAgentProfile(name string, raw []byte) error {
	if !onlineAgentPath(name) {
		return stage.Err
	}
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return stage.Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return stage.Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil {
		return stage.Err
	}
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return stage.Err
	}
	n, written := f.Write(raw)
	synced := f.Sync()
	closed = f.Close()
	if written != nil || n != len(raw) || synced != nil || closed != nil {
		return stage.Err
	}
	return nil
}

func runOnlineAgentProfile(ctx context.Context, args []string, out io.Writer) error {
	return runOnlineAgentProfileForKind(ctx, args, out, "agent-profile", onlineAgentProfileKind)
}

func runOnlineAgentProfileForKind(ctx context.Context, args []string, out io.Writer, command, kind string) error {
	if ctx.Err() != nil || len(args) != 10 || args[0] != command || args[9] != "--separate-limited-account" {
		return stage.Err
	}
	p := onlineAgentProfile{kind, args[2], separateAgentAuthPurpose, args[3], args[4], args[5], args[6], args[7], args[8]}
	if !p.validFor(kind) || !onlineAgentPath(args[1]) || args[1] == p.AuthFile || args[1] == p.PolicyFile {
		return stage.Err
	}
	_, policy, auth, e := readOnlineAgentInputs(p)
	if e != nil {
		return e
	}
	defer clear(policy.raw)
	defer clear(auth.raw)
	raw, e := json.Marshal(p)
	if e != nil || ctx.Err() != nil {
		return stage.Err
	}
	if e = writeOnlineAgentProfile(args[1], raw); e != nil {
		return e
	}
	stored, e := readOnlineAgentFile(args[1], 65536)
	if e != nil {
		return e
	}
	defer clear(stored.raw)
	if !bytes.Equal(stored.raw, raw) || !policy.current(65536) || !auth.current(16384) || ctx.Err() != nil {
		return stage.Err
	}
	message := stored.digest + "\n"
	n, e := io.WriteString(out, message)
	if e != nil {
		return e
	}
	if n != len(message) {
		return io.ErrShortWrite
	}
	if ctx.Err() != nil {
		return stage.Err
	}
	return nil
}

type onlineAgentOperations struct {
	platform func() error
	work     func(context.Context, string, string, map[string][]byte, []string, []string, guard.OnlinePolicy, guard.LimitedProviderAuth) (guard.OnlineWorkResult, error)
	remote   func(context.Context, string, string, map[string][]byte, []string, []string, guard.OnlinePolicy, func() (guard.LimitedProviderAuth, error)) (guard.OnlineWorkResult, error)
	current  func() bool
}

func runOnlineAgentWork(ctx context.Context, args []string, out io.Writer, state string) error {
	return runOnlineAgentWorkUsing(ctx, args, out, state, onlineAgentOperations{platform: guard.CheckOnlineOwnerPlatform, work: guard.WorkOnlineChangesWithState})
}

func runRemoteOnlineAgentWork(ctx context.Context, args []string, out io.Writer, remoteProfile, remoteDigest string) error {
	if len(args) != 11 || !onlineAgentPath(remoteProfile) || !canonicalWorkDigest(remoteDigest) || pathWithinOnlineSnapshot(args[5], remoteProfile) {
		return stage.Err
	}
	var completed remotework.Completed
	ops := onlineAgentOperations{platform: func() error { return nil }, current: func() bool { return completed.Current() }}
	ops.remote = func(c context.Context, _ string, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error)) (guard.OnlineWorkResult, error) {
		r, e := remotework.RunAgent(c, remoteProfile, remoteDigest, image, files, candidates, argv, policy, readAuth)
		if e != nil {
			return guard.OnlineWorkResult{}, e
		}
		completed = r
		return guard.OnlineWorkResult{Files: r.Files, Stdout: r.Stdout, Stderr: r.Stderr, ExitCode: r.ExitCode}, nil
	}
	// The remote runtime is selected by the pinned worker config, never a host path.
	return runOnlineAgentWorkUsing(ctx, args, out, "", ops)
}

func pathWithinOnlineSnapshot(snapshot, name string) bool {
	rel, e := filepath.Rel(snapshot, name)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func runOnlineAgentWorkUsing(ctx context.Context, args []string, out io.Writer, state string, ops onlineAgentOperations) error {
	local := ops.work != nil && ops.remote == nil
	remote := ops.work == nil && ops.remote != nil && ops.current != nil
	if ctx.Err() != nil || len(args) != 11 || args[0] != "agent-work" || args[3] != "project-work-changes" || (!local && !remote) || (local && !onlineAgentPath(state)) || (remote && state != "") || !onlineAgentPath(args[1]) || !canonicalWorkDigest(args[2]) || ops.platform == nil {
		return stage.Err
	}
	workArgs := append(append([]string{}, args[3:]...), codexAgentEntrypoint, "--task", "public-task-placeholder")
	if !validOwnerWorkArgs(workArgs) {
		return stage.Err
	}
	if e := ops.platform(); e != nil {
		return e
	} // No provider token read on unsupported hosts.
	profileFile, e := readOnlineAgentFile(args[1], 65536)
	if e != nil {
		return e
	}
	defer clear(profileFile.raw)
	p, e := decodeOnlineAgentProfile(profileFile.raw, args[2])
	if e != nil || p.Image != args[7] {
		return stage.Err
	}
	for _, name := range []string{args[1], p.AuthFile, p.PolicyFile} {
		if pathWithinOnlineSnapshot(args[5], name) {
			return stage.Err
		}
	}
	policy, policyFile, e := readOnlineAgentPolicy(p)
	if e != nil {
		return e
	}
	defer clear(policyFile.raw)
	var auth onlineAgentFile
	defer func() { clear(auth.raw) }()
	authRead := false
	authInvalid := false
	workArgs[len(workArgs)-1] = p.Task
	adapter := func(c context.Context, selectedState, image string, files map[string][]byte, candidates, argv []string, _ io.Reader, output io.Writer, pty bool) (map[string][]byte, *int, error) {
		if pty || selectedState != state || image != p.Image || len(argv) != 3 || argv[0] != codexAgentEntrypoint || argv[1] != "--task" || argv[2] != p.Task {
			return nil, nil, guard.Err
		}
		if !profileFile.current(65536) || !policyFile.current(65536) {
			return nil, nil, guard.Err
		}
		readAuth := func() (guard.LimitedProviderAuth, error) {
			if authRead || c.Err() != nil || !profileFile.current(65536) || !policyFile.current(65536) {
				authInvalid = true
				return guard.LimitedProviderAuth{}, guard.Err
			}
			authRead = true
			var e error
			auth, e = readOnlineAgentAuth(p)
			if e != nil {
				authInvalid = true
				return guard.LimitedProviderAuth{}, e
			}
			for _, data := range files {
				if bytes.Contains(data, auth.raw) {
					authInvalid = true
					return guard.LimitedProviderAuth{}, guard.Err
				}
			}
			return guard.LimitedProviderAuth{Purpose: separateAgentAuthPurpose, Provider: "openai-codex", Token: append([]byte{}, auth.raw...)}, nil
		}
		var result guard.OnlineWorkResult
		var e error
		if remote {
			result, e = ops.remote(c, state, image, files, candidates, argv, policy, readAuth)
		} else {
			credential, re := readAuth()
			if re != nil {
				return nil, nil, re
			}
			defer clear(credential.Token)
			result, e = ops.work(c, state, image, files, candidates, argv, policy, credential)
		}
		if e != nil {
			return nil, nil, e
		}
		if !authRead || authInvalid || len(auth.raw) == 0 {
			return nil, nil, guard.Err
		}
		if bytes.Contains(result.Stdout, auth.raw) || bytes.Contains(result.Stderr, auth.raw) {
			return nil, nil, guard.Err
		}
		for _, data := range result.Files {
			if bytes.Contains(data, auth.raw) {
				return nil, nil, guard.Err
			}
		}
		return publishPodmanFiniteOutput(c, output, os.Stderr, guard.PodmanFiniteWorkResult{Files: result.Files, Stdout: result.Stdout, Stderr: result.Stderr, ExitCode: result.ExitCode})
	}
	final := func() error {
		if ctx.Err() != nil || !authRead || authInvalid || !profileFile.current(65536) || !policyFile.current(65536) || !auth.current(16384) || (remote && !ops.current()) {
			return guard.Err
		}
		return nil
	}
	return runWorkChangesUsingFinal(ctx, workArgs, nil, out, state, adapter, final)
}
