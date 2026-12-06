package trustedapplication

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

type applicationOperations struct {
	prepare func(context.Context, string, aa.Verified, string) (guard.ApplicationSession, error)
}

// Serve is only the fixed native-root application service. It neither accepts
// agent requests nor resolves a vault, and owns the provided connection streams.
func Serve(parent context.Context, name string, in io.Reader, out io.Writer) (err error) {
	stage := "worker-entry"
	defer func() {
		if err != nil {
			err = workerFailureAt(stage, err)
		}
	}()
	if contextOK(parent) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || name != ConfigPath || guard.CheckOnlineOwnerPlatform() != nil {
		return workerFailureAt(stage, Err)
	}
	stage = "worker-pipes"
	rc, wc, e := applicationWorkerPipes(in, out)
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	in, out = rc, wc
	defer func() {
		for _, c := range []io.Closer{rc, wc} {
			if e := c.Close(); e != nil && !errors.Is(e, os.ErrClosed) {
				err = workerFailureAt("worker-lease-close", err)
			}
		}
	}()
	ctx, cancel := context.WithTimeout(parent, aa.MaxLifetime)
	defer cancel()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); rc.Close(); wc.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
		if ctx.Err() != nil {
			err = workerFailureAt("worker-context", err)
		}
	}()
	stage = "worker-self"
	running, e := openRunningWorker()
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	defer func() {
		if running.file.Close() != nil {
			err = workerFailureAt("worker-self-close", err)
		}
	}()
	stage = "worker-config"
	c, ch, current, e := loadWorker(ctx, name, running)
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	stage = "worker-identity"
	machine, boot, self, e := running.identity()
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	binding := aa.WorkerBinding{Machine: machine, Boot: boot, Architecture: runtime.GOARCH, WorkerSHA256: self, ConfigSHA256: ch}
	return serveUsing(ctx, c, binding, current, in, out, applicationOperations{guard.PrepareApplication})
}

type workerReservation struct {
	root     *os.Root
	name, id string
}

func (r *workerReservation) Close() error { return r.root.Close() }
func (r *workerReservation) current() bool {
	f, e := securefs.OpenRootFile(r.root, r.name, os.O_RDONLY, 0)
	if e != nil {
		return false
	}
	id, ie := securefs.Identity(f)
	private := securefs.Private(f, false)
	raw, re := io.ReadAll(io.LimitReader(f, 128))
	ce := f.Close()
	return ie == nil && re == nil && ce == nil && private && id == r.id && bytes.Equal(raw, []byte("ANV-GUARDED-APPLICATION-WORKER-SPENT-1\n"))
}
func reserveWorker(c WorkerConfig, v aa.Verified) (reservation *workerReservation, err error) {
	root, e := os.OpenRoot(c.StateParent)
	if e != nil || !securefs.PrivateRoot(root) {
		if root != nil {
			root.Close()
		}
		return nil, Err
	}
	good := false
	defer func() {
		if !good {
			root.Close()
		}
	}()
	f, e := securefs.OpenRootFile(root, "application-used-"+v.Receipt(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, Err
	}
	raw := []byte("ANV-GUARDED-APPLICATION-WORKER-SPENT-1\n")
	n, we := f.Write(raw)
	sy := f.Sync()
	ce := f.Close()
	if we != nil || n != len(raw) || sy != nil || ce != nil || securefs.SyncDirectory(root) != nil {
		return nil, Err
	}
	name := "application-used-" + v.Receipt()
	held, e := securefs.OpenRootFile(root, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	id, ie := securefs.Identity(held)
	ce = held.Close()
	if ie != nil || ce != nil {
		return nil, Err
	}
	good = true
	return &workerReservation{root, name, id}, nil
}

func serveUsing(ctx context.Context, c WorkerConfig, binding aa.WorkerBinding, current func() bool, in io.Reader, out io.Writer, ops applicationOperations) (err error) {
	stage := "worker-admission"
	defer func() {
		if err != nil {
			err = workerFailureAt(stage, err)
		}
	}()
	if contextOK(ctx) != nil || !c.valid() || !binding.Valid() || current == nil || !current() || ops.prepare == nil {
		return workerFailureAt(stage, Err)
	}
	stage = "hello-frame"
	var h hello
	if aa.ReadFrame(in, aa.PublicLimit, &h) != nil || h.Kind != protocolKind || h.Version != 1 || !aa.Nonce(h.Nonce) || h.Worker != binding {
		return workerFailureAt(stage, Err)
	}
	stage = "approval"
	v, e := aa.Verify(h.Approval, time.Now())
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	stage = "approval-binding"
	p := v.Plan()
	if h.RequestSHA256 != v.RequestSHA256() || h.Receipt != v.Receipt() || p.Worker != binding || p.Backend != c.Backend || p.Image != c.Image || p.ManifestSHA256 != c.ManifestSHA256 || !bytes.Equal(h.Approval.Authority, c.Authority) || !aa.NamesAllowed(p.Keys, c.DataKeys) || !current() {
		return workerFailureAt(stage, Err)
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(p.ExpiresUnix, 0))
	defer cancel()
	stage = "framing-closers"
	rc, readOK := in.(io.Closer)
	wc, writeOK := out.(io.Closer)
	if !readOK || !writeOK {
		return workerFailureAt(stage, Err)
	}
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); rc.Close(); wc.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
		if ctx.Err() != nil {
			err = workerFailureAt("session-context", err)
		}
	}()
	stage = "worker-reservation"
	reservation, e := reserveWorker(c, v)
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	defer func() {
		if reservation.Close() != nil {
			err = workerFailureAt("reservation-close", err)
		}
	}()
	previousCurrent := current
	current = func() bool { return ctx.Err() == nil && previousCurrent() && reservation.current() }
	stage = "state-directory"
	state := filepath.Join(c.StateParent, "application-"+h.Nonce)
	if securefs.MkdirPrivate(state) != nil || !current() {
		return workerFailureAt(stage, Err)
	}
	stage = "guard-prepare"
	session, e := ops.prepare(ctx, state, v, h.Nonce)
	if e != nil {
		return workerFailureAt(stage, e)
	}
	defer func() {
		if closeErr := session.Close(); closeErr != nil {
			if err != nil {
				err = workerFailureAt("application-defer-close", err)
			} else {
				err = workerFailureAt("application-defer-close", closeErr)
			}
		}
	}()
	stage = "bootstrap-binding"
	bootstrap, e := aa.Bootstrap(v, h.Nonce)
	if e != nil {
		return workerFailureAt(stage, Err)
	}
	if session.Bootstrap().RequestSHA256 != bootstrap.RequestSHA256 || !session.Current(ctx) || !current() {
		return workerSessionFailureAt(stage, session)
	}
	stage = "ready-output"
	r := ready{"anv-guarded-application-ready-1", 1, h.Nonce, h.RequestSHA256, h.Receipt, binding, bootstrap}
	if aa.WriteFrame(out, aa.PublicLimit, r) != nil || ctx.Err() != nil || !current() || !session.Current(ctx) {
		return workerSessionFailureAt(stage, session)
	}
	stage = "selected-frame"
	var selected aa.SelectedValues
	defer selected.Clear()
	if aa.ReadFrame(in, aa.SelectedLimit, &selected) != nil {
		return workerFailureAt(stage, Err)
	}
	stage = "selected-binding-eof"
	if !selected.Valid(bootstrap) || aa.EOF(in) != nil || !current() || !session.Current(ctx) {
		return workerSessionFailureAt(stage, session)
	}
	stage = "application-run"
	succeeded, runErr := session.Run(ctx, selected)
	if runErr != nil {
		return workerFailureAt(stage, runErr)
	}
	selected.Clear()
	stage = "application-close-current"
	if session.Close() != nil || !v.Current(time.Now()) || !current() {
		return workerFailureAt(stage, Err)
	}
	stage = "result-output"
	if aa.WriteFrame(out, aa.PublicLimit, result{"anv-guarded-application-result-1", 1, h.Nonce, h.RequestSHA256, h.Receipt, succeeded}) != nil || ctx.Err() != nil || !current() {
		return workerFailureAt(stage, Err)
	}
	return nil
}
