package remotework

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

type agentOperations struct {
	capability func(context.Context, string, WorkerConfig, guard.OnlinePolicy) error
	work       func(context.Context, string, WorkerConfig, agentRequest, guard.OnlinePolicy, guard.LimitedProviderAuth) (Result, error)
}

func guardedAgentCapability(ctx context.Context, state string, c WorkerConfig, p guard.OnlinePolicy) error {
	if c.Backend != "docker" || c.OnlinePolicySHA256 == "" || agentPolicyHash(p) != c.OnlinePolicySHA256 {
		return Err
	}
	return guard.CheckOnlineChangesWithState(ctx, state, c.Image, p)
}

func guardedAgentWork(ctx context.Context, state string, c WorkerConfig, r agentRequest, p guard.OnlinePolicy, a guard.LimitedProviderAuth) (Result, error) {
	if c.Backend != "docker" || r.PolicySHA256 != c.OnlinePolicySHA256 || agentPolicyHash(p) != r.PolicySHA256 {
		return Result{}, Err
	}
	x, e := guard.WorkOnlineChangesWithState(ctx, state, c.Image, r.Files, r.Candidates, r.Argv, p, a)
	if e != nil {
		return Result{}, Err
	}
	return Result{r.Nonce, x.Files, x.Stdout, x.Stderr, x.ExitCode, agentDigest(r)}, nil
}

// The first public frame selects a closed protocol. V1 keeps its original
// canonical header/parser and execution path; online never reinterprets it.
func serveProtocolUsing(ctx context.Context, name string, in io.Reader, out io.Writer, finite workerOperations, online agentOperations, identity func() (string, string, string, error)) error {
	if contextOK(ctx) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return Err
	}
	raw, e := readAgentFrame(in, headerLimit)
	if e != nil {
		return Err
	}
	defer clear(raw)
	var tag struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(raw, &tag) != nil {
		return Err
	}
	if tag.Kind == protocol {
		var prefix [4]byte
		binary.BigEndian.PutUint32(prefix[:], uint32(len(raw)))
		return serveUsing(ctx, name, io.MultiReader(bytes.NewReader(prefix[:]), bytes.NewReader(raw), in), out, finite, identity)
	}
	if tag.Kind == agentPTYProtocol {
		var hello agentPTYHello
		if canonical(raw, &hello) != nil {
			return Err
		}
		return serveAgentPTY(ctx, name, hello, in, out, identity)
	}
	var hello agentHeader
	if tag.Kind != agentProtocol || canonical(raw, &hello) != nil {
		return Err
	}
	return serveAgentUsing(ctx, name, hello, in, out, online, identity)
}

func serveAgentUsing(ctx context.Context, name string, hello agentHeader, in io.Reader, out io.Writer, ops agentOperations, identity func() (string, string, string, error)) (err error) {
	stage := "worker-entry"
	var closedCause error
	defer func() {
		if err != nil {
			err = workerFailureAt(stage, closedCause)
		}
	}()
	if contextOK(ctx) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || ops.capability == nil || ops.work == nil || identity == nil {
		return Err
	}
	stage = "worker-config"
	raw, configID, e := privateRead(name, 65536)
	if e != nil {
		return Err
	}
	defer clear(raw)
	var c WorkerConfig
	if canonical(raw, &c) != nil || !c.valid() || c.Backend != "docker" || !digestString(c.OnlinePolicySHA256, 64) {
		return Err
	}
	configSHA := hash(raw)
	// CLI configuration is fixed at /etc/anv/remote-worker.json, making this
	// protected sibling /etc/anv/online-policy.json. No client supplies a path.
	policyName := filepath.Join(filepath.Dir(name), "online-policy.json")
	stage = "online-policy"
	policyRaw, policyID, e := privateRead(policyName, 65536)
	if e != nil {
		return Err
	}
	defer clear(policyRaw)
	var policy guard.OnlinePolicy
	if hash(policyRaw) != c.OnlinePolicySHA256 || canonical(policyRaw, &policy) != nil || guard.ValidateOnlinePolicy(policy) != nil {
		return Err
	}
	stage = "worker-identity"
	machine, boot, executable, e := identity()
	if e != nil {
		return Err
	}
	expected := workerBinding{machine, boot, runtime.GOARCH, executable, configSHA}
	stage = "hello-binding"
	if hello.Kind != agentProtocol || !digestString(hello.Nonce, 32) || !digestString(hello.RequestSHA256, 64) || hello.Backend != c.Backend || hello.Image != c.Image || hello.PolicySHA256 != c.OnlinePolicySHA256 || hello.Expected != expected {
		return Err
	}
	stage = "state-parent"
	r, e := os.OpenRoot(c.StateParent)
	if e != nil {
		return Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil {
		return Err
	}
	current := func() bool {
		config, id, e := privateRead(name, 65536)
		if e != nil {
			return false
		}
		defer clear(config)
		public, pid, e := privateRead(policyName, 65536)
		if e != nil {
			return false
		}
		defer clear(public)
		m, b, x, e := identity()
		return e == nil && id == configID && hash(config) == configSHA && pid == policyID && hash(public) == c.OnlinePolicySHA256 && m == machine && b == boot && x == executable
	}
	state := filepath.Join(c.StateParent, "remote-"+hello.Nonce)
	stage = "pre-capability-binding"
	if !current() {
		return Err
	}
	stage = "state-initialization"
	if guard.InitRuntimeState(state) != nil {
		return Err
	}
	stage = "source-free-capability"
	if e := ops.capability(ctx, state, c, policy); e != nil {
		// Retain only existing closed codes, never the guard cause/error chain.
		phase, detail := guard.OnlineFailureCodes(e)
		closedCause = &guard.OnlineRefusal{Phase: phase, Detail: detail}
		return Err
	}
	stage = "post-capability-binding"
	if contextOK(ctx) != nil || !current() {
		return Err
	}
	// This ready is sent only after a source-free ONLINE transaction in the same
	// immutable image/policy completed exact cleanup. No real auth has been read.
	stage = "ready-output"
	if frameWrite(out, agentHeaderLimit, agentReady{agentReadyKind, hello}) != nil || contextOK(ctx) != nil || !current() {
		return Err
	}
	var req agentRequest
	stage = "public-request"
	if frameRead(in, requestLimit, &req) != nil || !validAgentRequest(req) || req.Nonce != hello.Nonce || req.PolicySHA256 != hello.PolicySHA256 || agentDigest(req) != hello.RequestSHA256 || contextOK(ctx) != nil || !current() {
		return Err
	}
	stage = "auth-intake"
	secret, e := readAgentAuth(in, hello)
	if e != nil {
		return Err
	}
	defer clear(secret.Token)
	stage = "request-binding"
	if realEOF(in) != nil || contextOK(ctx) != nil || !current() || agentContains(req.Files, req.Argv, secret.Token) {
		return Err
	}
	auth := guard.LimitedProviderAuth{Purpose: secret.Purpose, Provider: secret.Provider, Token: secret.Token}
	stage = "agent-work"
	result, e := ops.work(ctx, state, c, req, policy, auth)
	if e != nil || contextOK(ctx) != nil || !current() || !validResult(result, hello.Nonce, hello.RequestSHA256, req.Candidates) || agentResultContains(result, secret.Token) {
		return Err
	}
	stage = "result-output"
	if frameWrite(out, resultLimit, agentResult{agentResultKind, result}) != nil || contextOK(ctx) != nil || !current() {
		return Err
	}
	return nil
}
