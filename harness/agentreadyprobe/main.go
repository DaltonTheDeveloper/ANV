// agentreadyprobe is an acceptance-only pre-authentication SSH readiness check.
// It never supplies provider credentials, sends a public work request or runs a
// model. OpenSSH implementation provenance belongs to the owning fixture.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

var refused = errors.New("agent readiness probe refused; retain worker state; no credential, agent result or cleanup authority")
var stopBeforeAuth = errors.New("intentional stop before provider authentication")

type options struct{ profile, profileSHA, image, policy, policySHA string }

func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func hexString(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func localPath(s string) bool {
	if !filepath.IsAbs(s) || filepath.Clean(s) != s || strings.ContainsRune(s, 0) {
		return false
	}
	if runtime.GOOS == "windows" {
		v := filepath.VolumeName(s)
		return len(v) == 2 && v[1] == ':' && ((v[0] >= 'a' && v[0] <= 'z') || (v[0] >= 'A' && v[0] <= 'Z'))
	}
	return true
}

func parse(args []string) (o options, err error) {
	if len(args) != 10 {
		return o, refused
	}
	values := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		key, value := args[i], args[i+1]
		if value == "" || values[key] != "" {
			return o, refused
		}
		switch key {
		case "--profile", "--profile-sha", "--image", "--policy", "--policy-sha":
		default:
			return o, refused
		}
		values[key] = value
	}
	o = options{values["--profile"], values["--profile-sha"], values["--image"], values["--policy"], values["--policy-sha"]}
	if !localPath(o.profile) || !localPath(o.policy) || !hexString(o.profileSHA, 64) || !hexString(o.policySHA, 64) || !strings.HasPrefix(o.image, "sha256:") || !hexString(strings.TrimPrefix(o.image, "sha256:"), 64) {
		return options{}, refused
	}
	return o, nil
}

type fileBinding struct {
	name, identity, parent, digest string
	limit                          int
	private                        bool
}

// Only the pinned public policy, native-private profile and its explicitly
// tagged SSH transport key are read. No provider-key argument or environment
// lookup exists. Original names/parents/native IDs/content are resampled.
func readFile(name string, limit int, private bool) (raw []byte, b fileBinding, err error) {
	if !localPath(name) {
		return nil, b, refused
	}
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return nil, b, refused
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return nil, b, refused
	}
	defer func() {
		if r.Close() != nil {
			clear(raw)
			raw = nil
			b = fileBinding{}
			err = refused
		}
	}()
	rootID, e := securefs.RootIdentity(r)
	if e != nil || private && !securefs.PrivateRoot(r) {
		return nil, b, refused
	}
	f, e := securefs.OpenRootFile(r, filepath.Base(name), os.O_RDONLY, 0)
	if e != nil {
		return nil, b, refused
	}
	before, se := f.Stat()
	id, ie := securefs.Identity(f)
	if se != nil || ie != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > int64(limit) || !securefs.SingleLink(f) || private && !securefs.Private(f, false) {
		f.Close()
		return nil, b, refused
	}
	raw, re := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	after, ae := f.Stat()
	stillPrivate := !private || securefs.Private(f, false)
	closed := f.Close()
	if re != nil || ae != nil || closed != nil || !stillPrivate || int64(len(raw)) != before.Size() || len(raw) > limit || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		clear(raw)
		return nil, b, refused
	}
	return raw, fileBinding{name, id, rootID, digest(raw), limit, private}, nil
}

func (b fileBinding) current() bool {
	raw, now, e := readFile(b.name, b.limit, b.private)
	defer clear(raw)
	return e == nil && now.identity == b.identity && now.parent == b.parent && now.digest == b.digest
}

func canonical(raw []byte, value any) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return false
	}
	encoded, e := json.Marshal(value)
	return e == nil && bytes.Equal(raw, encoded)
}

func transportKey(raw []byte) bool {
	var value struct {
		Kind string `json:"kind"`
		Seed []byte `json:"seed"`
	}
	defer func() { clear(value.Seed) }()
	return canonical(raw, &value) && value.Kind == "anv-remote-worker-transport-key-1" && len(value.Seed) == 32
}

type receipt struct {
	Kind                            string `json:"kind"`
	Marker                          string `json:"marker"`
	Classification                  string `json:"classification"`
	ProfileSHA256                   string `json:"profile_sha256"`
	PolicySHA256                    string `json:"policy_sha256"`
	Image                           string `json:"image"`
	ConnectionNonce                 string `json:"connection_nonce"`
	AuthCallbackCount               int32  `json:"auth_callback_count"`
	SameConnectionCapabilityReached bool   `json:"same_connection_capability_reached"`
	RunAgentRefused                 bool   `json:"run_agent_refused"`
	CallerContextAlive              bool   `json:"caller_context_alive"`
	LocalBindingCurrent             bool   `json:"local_binding_current"`
	ProviderAuthSupplied            bool   `json:"provider_auth_supplied"`
	PublicRequestSent               bool   `json:"public_request_sent"`
	AgentExecuted                   bool   `json:"agent_executed"`
	ResultAuthority                 bool   `json:"result_authority"`
	CleanupAuthority                bool   `json:"cleanup_authority"`
	FullProductCompletion           bool   `json:"full_product_completion"`
}

type readyRun func(context.Context, func() (guard.LimitedProviderAuth, error)) (remotework.Completed, error)

func observe(ctx context.Context, run readyRun, current func() bool) (value receipt, err error) {
	var count atomic.Int32
	var admitted atomic.Bool
	stage := "remote-error"
	var source error
	present := false
	defer func() {
		if err != nil {
			err = failedProbe(ctx, stage, source, count.Load(), admitted.Load(), present)
		}
	}()
	result, e := run(ctx, func() (guard.LimitedProviderAuth, error) {
		n := count.Add(1)
		if n == 1 && ctx.Err() == nil && current() && ctx.Err() == nil {
			admitted.Store(true)
		}
		return guard.LimitedProviderAuth{}, stopBeforeAuth
	})
	source = e
	present = result.Files != nil || len(result.Stdout) != 0 || len(result.Stderr) != 0 || result.ExitCode != 0 || result.Nonce != "" || result.RequestSHA256 != ""
	var remote *remotework.Refusal
	if e == nil {
		return receipt{}, refused
	}
	stage = "remote-error-class"
	if !errors.Is(e, remotework.Err) {
		return receipt{}, refused
	}
	stage = "remote-refusal"
	if !errors.As(e, &remote) {
		return receipt{}, refused
	}
	stage = "remote-nonce"
	if !hexString(remote.Nonce, 32) {
		return receipt{}, refused
	}
	stage = "callback-count"
	if count.Load() != 1 {
		return receipt{}, refused
	}
	stage = "callback-admitted"
	if !admitted.Load() {
		return receipt{}, refused
	}
	stage = "caller-context"
	if ctx.Err() != nil {
		return receipt{}, refused
	}
	stage = "final-binding"
	if !current() {
		return receipt{}, refused
	}
	stage = "final-context"
	if ctx.Err() != nil {
		return receipt{}, refused
	}
	stage = "result-current"
	if result.Current() {
		return receipt{}, refused
	}
	stage = "result-fields"
	if result.Files != nil || len(result.Stdout) != 0 || len(result.Stderr) != 0 || result.ExitCode != 0 || result.Nonce != "" || result.RequestSHA256 != "" {
		return receipt{}, refused
	}
	return receipt{Kind: "anv-agent-ready-probe-1", Marker: "ANV_OPENSSH_CAPABILITY_REACHED_ONLY", Classification: "PINNED_SSH_SAME_CONNECTION_CAPABILITY_REACHED_ONLY", ConnectionNonce: remote.Nonce, AuthCallbackCount: 1, SameConnectionCapabilityReached: true, RunAgentRefused: true, CallerContextAlive: true, LocalBindingCurrent: true}, nil
}

func run(ctx context.Context, args []string, out io.Writer) (err error) {
	stage := "arguments"
	defer func() {
		if err != nil {
			var failure *probeFailure
			if !errors.As(err, &failure) {
				err = failedProbe(ctx, stage, nil, 0, false, false)
			}
		}
	}()
	o, e := parse(args)
	if e != nil || ctx.Err() != nil {
		return refused
	}
	stage = "policy-file"
	policyRaw, policyFile, e := readFile(o.policy, 16384, false)
	if e != nil {
		return refused
	}
	defer clear(policyRaw)
	var policy guard.OnlinePolicy
	stage = "policy-binding"
	if policyFile.digest != o.policySHA || !canonical(policyRaw, &policy) || guard.ValidateOnlinePolicy(policy) != nil {
		return refused
	}
	stage = "profile-file"
	profileRaw, profileFile, e := readFile(o.profile, 65536, true)
	if e != nil {
		return refused
	}
	defer clear(profileRaw)
	var profile remotework.Profile
	stage = "profile-binding"
	if profileFile.digest != o.profileSHA || !canonical(profileRaw, &profile) || profile.Kind != "anv-remote-worker-profile-1" || !localPath(profile.KeyPath) || !hexString(profile.KeySHA256, 64) {
		return refused
	}
	stage = "transport-file"
	keyRaw, keyFile, e := readFile(profile.KeyPath, 1024, true)
	if e != nil {
		return refused
	}
	stage = "transport-domain"
	validKey := keyFile.digest == profile.KeySHA256 && transportKey(keyRaw)
	clear(keyRaw)
	if !validKey {
		return refused
	}
	current := func() bool { return profileFile.current() && keyFile.current() && policyFile.current() }
	stage = "local-context"
	if ctx.Err() != nil {
		return refused
	}
	stage = "local-binding"
	if !current() {
		return refused
	}
	// These bytes/argv are valid public request material, but RunAgent must not
	// transmit them: this callback intentionally fails before its frame writes.
	files := map[string][]byte{"ready-probe.txt": []byte("ANV fixed public pre-auth readiness probe\n")}
	argv := []string{"/usr/local/libexec/anv-codex-agent", "--task", "ANV pre-auth probe; no credentials will be supplied"}
	value, e := observe(ctx, func(call context.Context, readAuth func() (guard.LimitedProviderAuth, error)) (remotework.Completed, error) {
		return remotework.RunAgent(call, o.profile, o.profileSHA, o.image, files, []string{"ready-probe.txt"}, argv, policy, readAuth)
	}, current)
	if e != nil {
		return e
	}
	value.ProfileSHA256, value.PolicySHA256, value.Image = o.profileSHA, o.policySHA, o.image
	stage = "receipt-encoding"
	raw, e := json.Marshal(value)
	if e != nil {
		return refused
	}
	raw = append(raw, '\n')
	stage = "receipt-output"
	n, e := out.Write(raw)
	if e != nil || n != len(raw) {
		return refused
	}
	stage = "receipt-context"
	if ctx.Err() != nil {
		return refused
	}
	stage = "receipt-binding"
	if !current() {
		return refused
	}
	stage = "receipt-final-context"
	if ctx.Err() != nil {
		return refused
	}
	return nil
}

func main() {
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	defer cancel()
	if e := run(ctx, os.Args[1:], os.Stdout); e != nil {
		renderProbeFailure(os.Stderr, e)
		os.Exit(1)
	}
}
