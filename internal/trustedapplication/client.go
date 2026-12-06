package trustedapplication

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
	"golang.org/x/crypto/ssh"
)

// Outcome grants status only. It contains no app stream, files or guest status.
type Outcome struct {
	binding   *boundProfile
	attempt   *vault.ApplicationAttempt
	succeeded bool
}

func (o Outcome) Succeeded() bool { return o.succeeded }
func (o Outcome) Current() bool {
	return o.binding != nil && o.attempt != nil && o.binding.current() && o.attempt.Current()
}

// Run spends the in-memory network attempt before opening the dedicated
// transport. The explicit vault unlock file is opened only after exact Ready.
func Run(parent context.Context, name, expected string, attempt *vault.ApplicationAttempt, unlockPath string) (out Outcome, err error) {
	if attempt == nil || attempt.Begin() != nil {
		return Outcome{}, ownerFailureAt("attempt-begin", Err)
	}
	if contextOK(parent) != nil {
		return Outcome{}, ownerFailureAt("owner-context", Err)
	}
	proof := attempt.Proof()
	v, e := aa.Verify(proof, time.Now())
	if e != nil {
		return Outcome{}, ownerFailureAt("approval", Err)
	}
	return runUsing(parent, name, expected, v, attempt.Current, func(r aa.BootstrapRequest) (aa.SelectedValues, error) { return attempt.ResolveKeyFile(unlockPath, r) }, attempt)
}

func runUsing(parent context.Context, name, expected string, v aa.Verified, current func() bool, resolve func(aa.BootstrapRequest) (aa.SelectedValues, error), attempt *vault.ApplicationAttempt) (out Outcome, err error) {
	stage := "owner-current"
	var stderrSeen atomic.Bool
	var workerHint atomic.Pointer[workerFacts]
	defer func() {
		if err != nil {
			out = Outcome{}
			base := ownerFailureAt(stage, err).(*failure)
			copy := *base
			copy.facts.StderrSeen = stderrSeen.Load()
			if hint := workerHint.Load(); hint != nil {
				copy.facts.WorkerStage = hint.WorkerStage
				copy.facts.GuardStage = hint.GuardStage
			}
			err = &copy
		}
	}()
	if contextOK(parent) != nil || !v.Current(time.Now()) || current == nil || resolve == nil || !current() {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "profile"
	b, e := loadProfile(name, expected)
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "profile-target"
	p := v.Plan()
	t := b.profile.Target
	if p.WorkerProfileSHA256 != expected || p.Worker != t.Worker || p.Backend != t.Backend || p.Image != t.Image || p.ManifestSHA256 != t.ManifestSHA256 || p.Root.AuthoritySHA256 != t.AuthoritySHA256 || !aa.NamesAllowed(p.Keys, t.DataKeys) {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "transport-key"
	signer, e := b.signer()
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	ctx, cancel := context.WithDeadline(parent, time.Unix(p.ExpiresUnix, 0))
	defer cancel()
	var entropy [16]byte
	if _, e = rand.Read(entropy[:]); e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	nonce := hex.EncodeToString(entropy[:])
	bootstrap, e := aa.Bootstrap(v, nonce)
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	h := hello{protocolKind, 1, nonce, v.RequestSHA256(), v.Receipt(), p.Worker, v.Proof()}
	stage = "tcp-dial"
	conn, e := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, "tcp", b.profile.Address)
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	defer func() {
		if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			out = Outcome{}
			err = ownerFailureAt("connection-close", err)
		}
		if ctx.Err() != nil {
			out = Outcome{}
			err = ownerFailureAt("final-context", err)
		}
	}()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); conn.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
	}()
	deadline, _ := ctx.Deadline()
	handshake := time.Now().Add(30 * time.Second)
	if deadline.Before(handshake) {
		handshake = deadline
	}
	stage = "handshake-deadline"
	if conn.SetDeadline(handshake) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	pin, _ := base64.StdEncoding.DecodeString(b.profile.HostKey)
	config := &ssh.ClientConfig{User: b.profile.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if !bytes.Equal(pin, k.Marshal()) {
			return Err
		}
		return nil
	}}
	stage = "ssh-handshake"
	connection, channels, requests, e := ssh.NewClientConn(conn, b.profile.Address, config)
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	stage = "session-deadline"
	if conn.SetDeadline(deadline) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "ssh-session"
	session, e := client.NewSession()
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	defer session.Close()
	stage = "stdin-pipe"
	in, e := session.StdinPipe()
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	defer in.Close()
	stage = "stdout-pipe"
	stdout, e := session.StdoutPipe()
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	session.Stderr = failureStderr{conn, &stderrSeen, &workerHint}
	stage = "worker-start"
	if session.Start(WorkerCommand) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	waited := false
	defer func() {
		if !waited {
			client.Close()
			session.Close()
			session.Wait()
		}
	}()
	stage = "hello-write"
	if aa.WriteFrame(in, aa.PublicLimit, h) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "ready-frame"
	var r ready
	want := ready{"anv-guarded-application-ready-1", 1, nonce, h.RequestSHA256, h.Receipt, p.Worker, bootstrap}
	if aa.ReadFrame(stdout, aa.PublicLimit, &r) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "ready-binding"
	rb, _ := json.Marshal(r)
	wb, _ := json.Marshal(want)
	if !bytes.Equal(rb, wb) || ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	// Exactly one synchronous lazy invocation; no key/value path is touched by
	// the client before this complete same-connection admission fence.
	stage = "lazy-resolver"
	values, e := resolve(bootstrap)
	defer values.Clear()
	if e != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "selected-validation"
	if !values.Valid(bootstrap) || ctx.Err() != nil || !current() || !b.current() {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "selected-write"
	if aa.WriteFrame(in, aa.SelectedLimit, values) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "input-close"
	if in.Close() != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	values.Clear()
	stage = "result-frame"
	var done result
	if aa.ReadFrame(stdout, aa.PublicLimit, &done) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "result-validation"
	if done.Kind != "anv-guarded-application-result-1" || done.Version != 1 || done.Nonce != nonce || done.RequestSHA256 != h.RequestSHA256 || done.Receipt != h.Receipt {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "result-eof"
	if aa.EOF(stdout) != nil {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "ssh-wait"
	waitErr := session.Wait()
	waited = true
	stage = "final-binding"
	if waitErr != nil || ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	// Checked owned closes precede the final current fence and public success.
	stage = "session-close"
	if ce := session.Close(); ce != nil && !errors.Is(ce, io.EOF) {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "client-close"
	if ce := client.Close(); ce != nil && !errors.Is(ce, io.EOF) && !errors.Is(ce, net.ErrClosed) {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	stage = "final-binding"
	if ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, ownerFailureAt(stage, Err)
	}
	return Outcome{b, attempt, done.Succeeded}, nil
}

type rejectStderr struct{ connection net.Conn }

func (w rejectStderr) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.connection.Close()
	return 0, Err
}
