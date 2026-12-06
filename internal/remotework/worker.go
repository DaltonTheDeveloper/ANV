package remotework

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const workerKind = "anv-public-finite-worker-config-1"

type WorkerConfig struct {
	Kind               string `json:"kind"`
	Backend            string `json:"backend"`
	Image              string `json:"image"`
	StateParent        string `json:"state_parent"`
	PodmanProfile      string `json:"podman_profile"`
	OnlinePolicySHA256 string `json:"online_policy_sha256,omitempty"`
}

type workerOperations struct {
	capability func(context.Context, string, WorkerConfig) error
	work       func(context.Context, string, WorkerConfig, request) (Result, error)
}

func (c WorkerConfig) valid() bool {
	return c.Kind == workerKind && backendString(c.Backend) && imageString(c.Image) && localPath(c.StateParent) && ((c.Backend == "docker" && c.PodmanProfile == "") || (c.Backend == "podman" && localPath(c.PodmanProfile))) &&
		(c.OnlinePolicySHA256 == "" || c.Backend == "docker" && digestString(c.OnlinePolicySHA256, 64))
}

func guardedWork(ctx context.Context, state string, c WorkerConfig, r request) (Result, error) {
	if c.Backend == "podman" {
		x, e := guard.WorkPodmanChangesWithState(ctx, c.PodmanProfile, state, c.Image, r.Files, r.Candidates, r.Argv)
		if e != nil {
			return Result{}, workerFailureContextAt("agent-work", e, ctx)
		}
		return Result{r.Nonce, x.Files, x.Stdout, x.Stderr, x.ExitCode, requestDigest(r)}, nil
	}
	var out, stderr cappedOutput
	x, e := guard.WorkChangesWithState(ctx, state, c.Image, r.Files, r.Candidates, r.Argv, bytes.NewReader(nil), &out, &stderr)
	if e != nil {
		return Result{}, Err
	}
	guestStderr, e := dockerGuestStderr(stderr.Bytes())
	if e != nil {
		return Result{}, Err
	}
	return Result{r.Nonce, x.Files, out.Bytes(), guestStderr, x.ExitCode, requestDigest(r)}, nil
}

// The existing journaled Docker API writes one owner control line before guest
// execution. Separate exactly that generated prefix; preserve every guest byte.
// It is neither guest output nor SSH diagnostic output, and conveys no cleanup
// authority. Missing/malformed metadata refuses rather than discarding stderr.
func dockerGuestStderr(raw []byte) ([]byte, error) {
	const prefix = "runtime transaction: "
	end := len(prefix) + 32 + 1
	if len(raw) < end || !bytes.HasPrefix(raw, []byte(prefix)) || raw[end-1] != '\n' || !digestString(string(raw[len(prefix):end-1]), 32) {
		return nil, Err
	}
	return raw[end:], nil
}

func guardedCapability(ctx context.Context, state string, c WorkerConfig) error {
	r := request{Files: map[string][]byte{"capability.txt": []byte("ANV public remote capability control\n")}, Candidates: []string{"capability.txt", "optional.txt"}, Argv: []string{"/bin/sleep", "0"}}
	x, e := guardedWork(ctx, state, c, r)
	if e != nil {
		// Work's failure identity is deliberately discarded at this boundary;
		// retain only the fixed observations, never a raw lower cause.
		failure := workerFailureContextAt("capability-work", e, ctx).(*workerFailure)
		failure.facts.Stage = "capability-work"
		return failure
	}
	if !validCapabilityResult(x, r.Files["capability.txt"]) {
		return workerFailureContextAt("capability-result", nil, ctx)
	}
	return nil
}

func validCapabilityResult(x Result, expected []byte) bool {
	return x.ExitCode == 0 && len(x.Files) == 1 && bytes.Equal(x.Files["capability.txt"], expected) && len(x.Stdout) == 0 && len(x.Stderr) == 0
}

type runningWorker struct {
	file *os.File
	info os.FileInfo
}

func openRunningWorker() (*runningWorker, error) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return nil, Err
	}
	// This deliberate fixed kernel magic-link open pins the actual running image,
	// including an old unlinked image after an ordinary atomic binary update.
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, Err
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 128<<20 {
		f.Close()
		return nil, Err
	}
	return &runningWorker{f, fi}, nil
}

func fixedIdentityFile(name string) (string, error) {
	f, e := os.Open(name)
	if e != nil {
		return "", Err
	}
	b, re := io.ReadAll(io.LimitReader(f, 65))
	ce := f.Close()
	if re != nil || ce != nil || len(b) > 64 {
		return "", Err
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func (w *runningWorker) identity() (machine, boot, executable string, e error) {
	machine, e = fixedIdentityFile("/etc/machine-id")
	if e != nil {
		return "", "", "", Err
	}
	boot, e = fixedIdentityFile("/proc/sys/kernel/random/boot_id")
	if e != nil || !digestString(machine, 32) || !validBoot(boot) {
		return "", "", "", Err
	}
	if _, e = w.file.Seek(0, io.SeekStart); e != nil {
		return "", "", "", Err
	}
	h := sha256.New()
	n, re := io.Copy(h, io.LimitReader(w.file, (128<<20)+1))
	after, ae := w.file.Stat()
	if re != nil || ae != nil || n != w.info.Size() || !os.SameFile(w.info, after) || w.info.Size() != after.Size() || !w.info.ModTime().Equal(after.ModTime()) {
		return "", "", "", Err
	}
	return machine, boot, hex.EncodeToString(h.Sum(nil)), nil
}

// Serve is the fixed trusted-owner entry point, not an agent command. State and
// durable transaction evidence are retained. Connection loss never proves that
// resources remain or that cleanup completed; it gives no retry/recovery grant.
func Serve(parent context.Context, name string, in io.Reader, out io.Writer) (err error) {
	reader, readOK := in.(io.Closer)
	writer, writeOK := out.(io.Closer)
	if !readOK || !writeOK {
		return Err
	}
	ctx, cancel := context.WithTimeout(parent, sessionLimit)
	defer cancel()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); reader.Close(); writer.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
		if ctx.Err() != nil {
			var finite *workerFailure
			if errors.As(err, &finite) && finite != nil && finite.facts.Context != "" {
				err = workerFailureContextAt("session-context", err, ctx)
			} else {
				err = Err
			}
		}
	}()
	running, e := openRunningWorker()
	if e != nil {
		return Err
	}
	defer func() {
		if running.file.Close() != nil {
			err = Err
		}
	}()
	return serveProtocolUsing(ctx, name, in, out, workerOperations{guardedCapability, guardedWork}, agentOperations{guardedAgentCapability, guardedAgentWork}, running.identity)
}

func serveUsing(parent context.Context, name string, in io.Reader, out io.Writer, ops workerOperations, identity func() (string, string, string, error)) (err error) {
	stage := "worker-entry"
	observedContext := parent
	var stop context.CancelFunc
	var closedCause error
	defer func() {
		// Observe before our own deferred cancellation changes the state.
		if err != nil {
			err = workerFailureContextAt(stage, closedCause, observedContext)
		}
		if stop != nil {
			stop()
		}
	}()
	if contextOK(parent) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || ops.capability == nil || ops.work == nil {
		return Err
	}
	stage = "worker-config"
	raw, configID, e := privateRead(name, 65536)
	if e != nil {
		return Err
	}
	var c WorkerConfig
	if canonical(raw, &c) != nil || !c.valid() {
		return Err
	}
	configHash := hash(raw)
	stage = "worker-identity"
	machine, boot, executable, e := identity()
	if e != nil {
		return Err
	}
	stage = "state-parent"
	r, e := os.OpenRoot(c.StateParent)
	if e != nil {
		return Err
	}
	private := securefs.PrivateRoot(r)
	closeErr := r.Close()
	if !private || closeErr != nil {
		return Err
	}
	ctx, cancel := context.WithTimeout(parent, sessionLimit)
	stop = cancel
	observedContext = ctx
	stage = "hello-binding"
	var hello header
	if frameRead(in, headerLimit, &hello) != nil || hello.Kind != protocol || !digestString(hello.Nonce, 32) || hello.Backend != c.Backend || hello.Image != c.Image || hello.Expected != (workerBinding{machine, boot, runtime.GOARCH, executable, configHash}) || (hello.RequestSHA256 != "" && !digestString(hello.RequestSHA256, 64)) || contextOK(ctx) != nil {
		return Err
	}
	state := filepath.Join(c.StateParent, "remote-"+hello.Nonce)
	stage = "state-initialization"
	if guard.InitRuntimeState(state) != nil {
		return Err
	}
	stage = "source-free-capability"
	if e := ops.capability(ctx, state, c); e != nil {
		closedCause = e
		return Err
	}
	stage = "capability-context"
	if contextOK(ctx) != nil {
		return Err
	}
	current := func() bool {
		now, id, e := privateRead(name, 65536)
		m, b, x, ie := identity()
		return e == nil && id == configID && hash(now) == configHash && ie == nil && m == machine && b == boot && x == executable
	}
	stage = "post-capability-binding"
	if !current() {
		return Err
	}
	stage = "ready-output"
	if frameWrite(out, headerLimit, ready{hello, machine, boot, runtime.GOARCH, executable, configHash}) != nil {
		return Err
	}
	stage = "public-request"
	// Capability-only closes its input here. A genuine EOF is required; a
	// missing or truncated request must never be confused with that choice.
	var prefix [1]byte
	n, re := in.Read(prefix[:])
	if n == 0 && re == io.EOF {
		if hello.RequestSHA256 != "" {
			return Err
		}
		stage = "request-context"
		return contextOK(ctx)
	}
	if n != 1 || re != nil {
		return Err
	}
	var requestValue request
	if frameRead(io.MultiReader(bytes.NewReader(prefix[:]), in), requestLimit, &requestValue) != nil || requestValue.Nonce != hello.Nonce || requestDigest(requestValue) != hello.RequestSHA256 || !validRequest(requestValue) || realEOF(in) != nil {
		return Err
	}
	stage = "request-context"
	if contextOK(ctx) != nil {
		return Err
	}
	stage = "request-currentness"
	if !current() {
		return Err
	}
	stage = "agent-work"
	result, e := ops.work(ctx, state, c, requestValue)
	if e != nil {
		closedCause = e
		return Err
	}
	stage = "result-context"
	if contextOK(ctx) != nil {
		return Err
	}
	stage = "result-currentness"
	if !current() {
		return Err
	}
	stage = "result-validation"
	if !validResult(result, hello.Nonce, hello.RequestSHA256, requestValue.Candidates) {
		return Err
	}
	stage = "result-output"
	if frameWrite(out, resultLimit, result) != nil {
		return Err
	}
	stage = "final-context"
	if contextOK(ctx) != nil {
		return Err
	}
	stage = "final-currentness"
	if !current() {
		return Err
	}
	return nil
}
