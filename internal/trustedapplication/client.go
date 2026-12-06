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
	if attempt == nil || attempt.Begin() != nil || contextOK(parent) != nil {
		return Outcome{}, Err
	}
	proof := attempt.Proof()
	v, e := aa.Verify(proof, time.Now())
	if e != nil {
		return Outcome{}, Err
	}
	return runUsing(parent, name, expected, v, attempt.Current, func(r aa.BootstrapRequest) (aa.SelectedValues, error) { return attempt.ResolveKeyFile(unlockPath, r) }, attempt)
}

func runUsing(parent context.Context, name, expected string, v aa.Verified, current func() bool, resolve func(aa.BootstrapRequest) (aa.SelectedValues, error), attempt *vault.ApplicationAttempt) (out Outcome, err error) {
	if contextOK(parent) != nil || !v.Current(time.Now()) || current == nil || resolve == nil || !current() {
		return Outcome{}, Err
	}
	defer func() {
		if err != nil {
			out = Outcome{}
			err = Err
		}
	}()
	b, e := loadProfile(name, expected)
	if e != nil {
		return Outcome{}, Err
	}
	p := v.Plan()
	t := b.profile.Target
	if p.WorkerProfileSHA256 != expected || p.Worker != t.Worker || p.Backend != t.Backend || p.Image != t.Image || p.ManifestSHA256 != t.ManifestSHA256 || p.Root.AuthoritySHA256 != t.AuthoritySHA256 || !aa.NamesAllowed(p.Keys, t.DataKeys) {
		return Outcome{}, Err
	}
	signer, e := b.signer()
	if e != nil {
		return Outcome{}, Err
	}
	ctx, cancel := context.WithDeadline(parent, time.Unix(p.ExpiresUnix, 0))
	defer cancel()
	var entropy [16]byte
	if _, e = rand.Read(entropy[:]); e != nil {
		return Outcome{}, Err
	}
	nonce := hex.EncodeToString(entropy[:])
	bootstrap, e := aa.Bootstrap(v, nonce)
	if e != nil {
		return Outcome{}, Err
	}
	h := hello{protocolKind, 1, nonce, v.RequestSHA256(), v.Receipt(), p.Worker, v.Proof()}
	conn, e := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, "tcp", b.profile.Address)
	if e != nil {
		return Outcome{}, Err
	}
	defer func() {
		if e := conn.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			out = Outcome{}
			err = Err
		}
		if ctx.Err() != nil {
			out = Outcome{}
			err = Err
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
	if conn.SetDeadline(handshake) != nil {
		return Outcome{}, Err
	}
	pin, _ := base64.StdEncoding.DecodeString(b.profile.HostKey)
	config := &ssh.ClientConfig{User: b.profile.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if !bytes.Equal(pin, k.Marshal()) {
			return Err
		}
		return nil
	}}
	connection, channels, requests, e := ssh.NewClientConn(conn, b.profile.Address, config)
	if e != nil {
		return Outcome{}, Err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	if conn.SetDeadline(deadline) != nil {
		return Outcome{}, Err
	}
	session, e := client.NewSession()
	if e != nil {
		return Outcome{}, Err
	}
	defer session.Close()
	in, e := session.StdinPipe()
	if e != nil {
		return Outcome{}, Err
	}
	defer in.Close()
	stdout, e := session.StdoutPipe()
	if e != nil {
		return Outcome{}, Err
	}
	session.Stderr = rejectStderr{conn}
	if session.Start(WorkerCommand) != nil {
		return Outcome{}, Err
	}
	waited := false
	defer func() {
		if !waited {
			client.Close()
			session.Close()
			session.Wait()
		}
	}()
	if aa.WriteFrame(in, aa.PublicLimit, h) != nil {
		return Outcome{}, Err
	}
	var r ready
	want := ready{"anv-guarded-application-ready-1", 1, nonce, h.RequestSHA256, h.Receipt, p.Worker, bootstrap}
	if aa.ReadFrame(stdout, aa.PublicLimit, &r) != nil {
		return Outcome{}, Err
	}
	rb, _ := json.Marshal(r)
	wb, _ := json.Marshal(want)
	if !bytes.Equal(rb, wb) || ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, Err
	}
	// Exactly one synchronous lazy invocation; no key/value path is touched by
	// the client before this complete same-connection admission fence.
	values, e := resolve(bootstrap)
	defer values.Clear()
	if e != nil || !values.Valid(bootstrap) || ctx.Err() != nil || !current() || !b.current() {
		return Outcome{}, Err
	}
	if aa.WriteFrame(in, aa.SelectedLimit, values) != nil || in.Close() != nil {
		return Outcome{}, Err
	}
	values.Clear()
	var done result
	if aa.ReadFrame(stdout, aa.PublicLimit, &done) != nil || done.Kind != "anv-guarded-application-result-1" || done.Version != 1 || done.Nonce != nonce || done.RequestSHA256 != h.RequestSHA256 || done.Receipt != h.Receipt || aa.EOF(stdout) != nil {
		return Outcome{}, Err
	}
	waitErr := session.Wait()
	waited = true
	if waitErr != nil || ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, Err
	}
	// Checked owned closes precede the final current fence and public success.
	if ce := session.Close(); ce != nil && !errors.Is(ce, io.EOF) {
		return Outcome{}, Err
	}
	if ce := client.Close(); ce != nil && !errors.Is(ce, io.EOF) && !errors.Is(ce, net.ErrClosed) {
		return Outcome{}, Err
	}
	if ctx.Err() != nil || !b.current() || !current() {
		return Outcome{}, Err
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
