package guard

// Under implementation: forward-only journaled source-free provider. There is
// deliberately no remove, recovery, completion or public Work method. Closing
// this controller releases local handles and never submits provider cleanup.
import (
	"context"
	"fmt"
	"sync"
)

type journaledPodman struct {
	mu       sync.Mutex
	lifetime context.Context
	cancel   context.CancelFunc
	w        *podmanLifecycle
	j        *v2Journal
	binding  v2Binding
	session  *kernelSession
	live     *podmanLivePublication
	owned    *podmanLivePublication // original ownership, retained after live refusal
	failed   bool
	closed   bool
}

// Original sealed ownership only: no source, exec, result or resume methods.
type podmanSealedCleanup interface {
	remove(context.Context) error
	close() error
}

func newJournaledPodman(ctx context.Context, a *podmanAPI, image, transaction, directory string) (*journaledPodman, error) {
	w, e := newPodmanLifecycle(a, image, transaction)
	if e != nil || ctx.Err() != nil {
		return nil, Err
	}
	w.journaled = true
	w.requestDial = a.dial
	b, e := makeV2Binding(ctx, a, image, transaction)
	if e != nil {
		return nil, Err
	}
	j, e := createV2Journal(directory, b)
	if e != nil {
		return nil, Err
	}
	lifetime, cancel := context.WithCancel(ctx)
	g := &journaledPodman{lifetime: lifetime, cancel: cancel, w: w, j: j, binding: b}
	if g.current(ctx) != nil || j.append("provider-gates-begin", "", nil) != nil || g.current(ctx) != nil {
		g.fail()
		return nil, Err
	}
	return g, nil
}

// Called under mu after IO helpers have returned and joined their owned pumps.
// No legacy lifecycle cleanup is reachable here, including after known ACKs.
func (g *journaledPodman) fail() error {
	g.failed = true
	g.live = nil
	if g.cancel != nil {
		g.cancel()
	}
	g.closeLocal()
	return Err
}

func (g *journaledPodman) failAt(stage string, cause error) error {
	g.fail()
	if cause != nil {
		return fmt.Errorf("%w: %s: %w", Err, stage, cause)
	}
	return workRefused(stage)
}

func (g *journaledPodman) close() {
	if g == nil {
		return
	}
	// Interrupt owned request contexts before waiting for the serialized owner.
	if g.cancel != nil {
		g.cancel()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	g.live = nil
	g.closeLocal()
}

func (g *journaledPodman) context(ctx context.Context) (context.Context, func()) {
	child, cancel := context.WithCancel(ctx)
	if g.lifetime == nil {
		cancel()
		return child, cancel
	}
	stop := context.AfterFunc(g.lifetime, cancel)
	return child, func() { stop(); cancel() }
}

func (g *journaledPodman) current(ctx context.Context) error {
	if g == nil || g.closed || g.failed || ctx.Err() != nil || g.lifetime == nil || g.lifetime.Err() != nil || g.w == nil || g.j == nil || g.j.closed || g.j.poisoned || g.j.recovered || g.j.state.sealed || g.j.intent.Binding != g.binding {
		return Err
	}
	if !g.j.current() {
		g.j.poison()
		return Err
	}
	b, e := makeV2Binding(ctx, g.w.api, g.binding.Image, g.binding.Transaction)
	if e != nil || b != g.binding {
		return Err
	}
	if g.w.volumeAcknowledged {
		o, e := observePodmanVolume(ctx, g.w.api, g.binding)
		if e != nil || o.presence != podmanPresent {
			return Err
		}
	}
	if g.w.containerAcknowledged {
		o, e := observePodmanContainer(ctx, g.w.api, g.binding, g.w.cid)
		if e != nil || o.presence != podmanPresent {
			return Err
		}
	}
	if g.session != nil && g.session.held(ctx) != nil {
		return Err
	}
	return nil
}

func (g *journaledPodman) publish(ctx context.Context, kind, execution string) error {
	if g.current(ctx) != nil {
		return g.fail()
	}
	var e error
	if kind == "exec-create-ack" {
		e = g.j.appendExecCreated(execution)
	} else if execution != "" {
		e = Err
	} else {
		cid := ""
		if kind == "container-ack" {
			cid = g.w.cid
		}
		e = g.j.append(kind, cid, nil)
	}
	if e != nil || g.current(ctx) != nil {
		return g.fail()
	}
	return nil
}

func (g *journaledPodman) create(ctx context.Context) error {
	if g == nil {
		return Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, done := g.context(ctx)
	defer done()
	if g.current(ctx) != nil || !g.j.state.provider || g.j.state.phase != "intent" || g.w.prepareCreateStrict(ctx) != nil {
		return g.fail()
	}
	if g.publish(ctx, "volume-start", "") != nil {
		return Err
	}
	if g.w.createVolume(ctx) != nil {
		return g.fail()
	}
	if g.publish(ctx, "volume-ack", "") != nil || g.publish(ctx, "container-start", "") != nil {
		return Err
	}
	if g.w.createContainer(ctx) != nil {
		return g.fail()
	}
	if g.apiState(ctx, "created") != nil || g.publish(ctx, "container-ack", "") != nil || g.apiState(ctx, "created") != nil {
		return g.fail()
	}
	return nil
}

func (g *journaledPodman) apiState(ctx context.Context, state string) error {
	if g.current(ctx) != nil {
		return Err
	}
	o, e := observePodmanContainer(ctx, g.w.api, g.binding, g.w.cid)
	if e != nil || o.presence != podmanPresent || o.state != state || g.current(ctx) != nil {
		return Err
	}
	return nil
}

func (g *journaledPodman) native(ctx context.Context, paused bool) error {
	if g.session == nil {
		return podmanStageFailure(Err, "provider native session absent", nil)
	}
	if e := g.current(ctx); e != nil {
		return podmanStageFailure(Err, "provider native initial current", e)
	}
	if _, e := g.session.check(ctx, paused); e != nil {
		return podmanStageFailure(Err, "provider native session check", e)
	}
	if e := g.current(ctx); e != nil {
		return podmanStageFailure(Err, "provider native final current", e)
	}
	return nil
}

func (g *journaledPodman) transition(ctx context.Context, op podmanOp) error {
	if g == nil {
		return Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, done := g.context(ctx)
	defer done()
	return g.transitionLocked(ctx, op)
}

// Caller holds g.mu and supplies its still-live actor context.
func (g *journaledPodman) transitionLocked(ctx context.Context, op podmanOp) error {
	if g.current(ctx) != nil {
		return g.failAt("provider transition current", nil)
	}
	switch op {
	case podmanContainerStart:
		if g.session != nil || g.j.state.phase != "container-ack" || g.publish(ctx, "start-begin", "") != nil {
			return g.failAt("provider start begin", nil)
		}
		if e := g.w.transitionPrepared(ctx, op); e != nil {
			return g.failAt("provider start request or postcondition", e)
		}
		workspace := kernelWorkspace{Name: g.w.volume, Label: "org.anv.run", Transaction: g.w.transaction}
		_, session, e := g.w.api.holdKernel(ctx, g.w.cid, workspace, nil, false)
		if e != nil {
			return g.failAt("provider start original kernel custody", e)
		}
		g.session = session
		locator, e := g.w.captureRetirement(ctx, session, false)
		if e != nil {
			return g.failAt("provider start retirement capture", e)
		}
		if locator.Binding != g.binding {
			return g.failAt("provider start retirement binding", nil)
		}
		if e := g.native(ctx, false); e != nil {
			return g.failAt("provider start retirement native gate", e)
		}
		parent := session.parent.identity()
		copy, e := v2RetirementCopy(&locator, g.binding, g.w.cid)
		if e != nil {
			return g.failAt("provider start locator metadata copy", e)
		}
		live := &podmanLivePublication{journal: g.j, api: g.w.api, session: session, data: session.data, lifetime: session.lifetime, parent: session.parent, identity: parent, locator: *copy}
		if g.j.appendNativeStart(&parent, &locator) != nil || g.native(ctx, false) != nil {
			return g.failAt("provider start native publication or postgate", nil)
		}
		g.owned, g.live = live, live
		return nil
	case podmanContainerPause, podmanContainerUnpause:
		paused := op == podmanContainerPause
		begin, ack := "pause-begin", "pause-ack"
		if !paused {
			begin, ack = "unpause-begin", "unpause-ack"
		}
		if g.native(ctx, !paused) != nil || g.publishLive(ctx, begin, "") != nil || g.native(ctx, !paused) != nil {
			return g.fail()
		}
		if g.w.transitionPrepared(ctx, op) != nil || g.native(ctx, paused) != nil {
			return g.fail()
		}
		if g.publishLive(ctx, ack, "") != nil || g.native(ctx, paused) != nil {
			return g.fail()
		}
		return nil
	default:
		return g.fail()
	}
}

func (g *journaledPodman) execFinite(ctx context.Context, argv []string, input []byte) (podmanExecResult, error) {
	result, _, err := g.execFiniteMode(ctx, argv, input, false)
	return result, err
}

// Only the integrated finite agent uses cleanupOnRejected. Seeds and legacy
// private callers retain their original sticky-refusal behavior.
func (g *journaledPodman) execFiniteAgent(ctx context.Context, argv []string, input []byte) (podmanExecResult, podmanSealedCleanup, error) {
	return g.execFiniteMode(ctx, argv, input, true)
}

func (g *journaledPodman) execFiniteMode(ctx context.Context, argv []string, input []byte, cleanupOnRejected bool) (podmanExecResult, podmanSealedCleanup, error) {
	if g == nil {
		return podmanExecResult{}, nil, Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ownerCtx := ctx // seal revokes the actor lifetime; never pass that derived ctx
	ctx, done := g.context(ctx)
	defer done()
	if g.current(ctx) != nil || !validExecInput(argv, input) || g.j.state.phase != "running" || g.native(ctx, false) != nil {
		return podmanExecResult{}, nil, g.fail()
	}
	if cleanupOnRejected && !g.j.state.work {
		return podmanExecResult{}, nil, g.fail()
	}
	hooks := &podmanExecGates{
		create: func() error {
			if g.publishLive(ctx, "exec-create-begin", "") != nil || g.native(ctx, false) != nil {
				return g.fail()
			}
			return nil
		},
		created: func(id string) error {
			if g.native(ctx, false) != nil {
				return g.fail()
			}
			return g.publishLive(ctx, "exec-create-ack", id)
		},
		start: func(id string) error {
			if id != g.j.state.execution || g.native(ctx, false) != nil {
				return g.fail()
			}
			if g.publishLive(ctx, "exec-start-begin", "") != nil || g.native(ctx, false) != nil {
				return g.fail()
			}
			return nil
		},
		terminal: func(id string) error {
			if id != g.j.state.execution || g.native(ctx, false) != nil {
				return g.fail()
			}
			return g.publishLive(ctx, "exec-terminal-ack", "")
		},
	}
	result, e := g.w.execFiniteGated(ctx, argv, input, g.session, hooks)
	if cleanupOnRejected && rejectedPodmanTerminal(result, e) {
		// This original call has returned its successful terminal gate. A full
		// post-ACK native check was skipped by the old policy-error path.
		if g.native(ctx, false) != nil {
			return podmanExecResult{}, nil, g.fail()
		}
		cleanup, closeErr := g.rejectedWorkCleanupLocked(ownerCtx, ctx)
		if closeErr != nil {
			return podmanExecResult{}, nil, closeErr
		}
		return podmanExecResult{}, cleanup, e
	}
	if e != nil {
		return podmanExecResult{}, nil, podmanStageFailure(g.fail(), "provider finite execution", e)
	}
	if !result.terminal {
		// Even a complete visible ACK after a failed return cannot expose a
		// successful result. The retained chain never permits recovered resume.
		return podmanExecResult{}, nil, podmanStageFailure(g.fail(), "provider finite terminal postgate", nil)
	}
	if e := g.native(ctx, false); e != nil {
		return podmanExecResult{}, nil, podmanStageFailure(g.fail(), "provider finite native postgate", e)
	}
	return result, nil, nil
}

func (g *journaledPodman) frozenFile(ctx context.Context, relative string) ([]byte, error) {
	if g == nil {
		return nil, Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ctx, done := g.context(ctx)
	defer done()
	if g.current(ctx) != nil || g.j.state.phase != "paused" || g.j.state.pending != "" || g.native(ctx, true) != nil {
		return nil, g.fail()
	}
	b, e := g.w.frozenFileHeld(ctx, relative, &g.session.identity, g.session)
	if e != nil || g.native(ctx, true) != nil {
		return nil, g.fail()
	}
	return b, nil
}
