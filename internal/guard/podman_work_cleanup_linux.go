//go:build linux

package guard

// Narrow destruction ownership for the integrated Work path. No legacy
// lifecycle flag is reset, no source can be read through this type, and pending
// deletion is never a retry grant. Public admission remains closed.
import (
	"context"
	"errors"
	"reflect"
	"time"
)

type podmanCleanupParent interface {
	volumeParentCustody
	absent(*podmanServiceRoot, string) error
	closeChecked() error
}

type podmanCleanupLifetime interface {
	kernelLifetime
	closeChecked() error
}

type podmanWorkCleanup struct {
	api            *podmanAPI
	journal        *v2Journal
	binding        v2Binding
	cid            string
	volume         string
	locator        retirementLocator
	parent         podmanCleanupParent
	lifetime       podmanCleanupLifetime
	used           bool
	closed         bool
	closeErr       error
	nativeClosed   bool
	nativeCloseErr error
}

// The current finite exec owner serializes under mu and returns only after all
// of its request/input/output pumps are joined and a genuine terminal ACK was
// published. Future interactive ownership must join its resize/IO actors before
// it may call this handover; a metadata seal cannot substitute for those facts.
func (g *journaledPodman) sealWorkCleanup(ctx context.Context) (*podmanWorkCleanup, error) {
	if g == nil {
		return nil, Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sealWorkCleanupLocked(ctx)
}

// Caller holds g.mu. ctx is the original cancellable caller context, not a
// child of the lifetime this handoff intentionally revokes.
func (g *journaledPodman) sealWorkCleanupLocked(ctx context.Context) (*podmanWorkCleanup, error) {
	if g.current(ctx) != nil || !g.liveMatches() || !g.j.state.work || g.j.state.sealed || g.j.state.phase != "paused" || g.j.state.pending != "" || g.j.state.execution != "" || g.j.state.resizePending || g.native(ctx, true) != nil {
		return nil, g.fail()
	}
	p := g.owned // close and transfer only original association-owned handles
	parent, parentOK := p.parent.(podmanCleanupParent)
	lifetime, lifetimeOK := p.lifetime.(podmanCleanupLifetime)
	if !parentOK || !lifetimeOK || !v2WorkBudgetAllows(len(p.journal.records), "work-seal") {
		return nil, g.fail()
	}
	c := &podmanWorkCleanup{api: p.api, journal: p.journal, binding: g.binding,
		cid: g.w.cid, volume: g.w.volume, locator: p.locator, parent: parent, lifetime: lifetime}
	// Admission is irreversibly closed before releasing a data reference. Move
	// ownership away from the old closer while still holding its serialization.
	g.closed = true
	g.live, g.owned, g.session, g.j = nil, nil, nil, nil
	if g.cancel != nil {
		g.cancel()
	}
	p.closed, p.session.closed = true, true
	p.session.data, p.session.parent, p.session.lifetime = nil, nil, nil
	data := p.data
	p.data = nil
	if data == nil || data.Close() != nil || c.current(ctx, false) != nil {
		c.close()
		return nil, workRefused("Podman cleanup data closure or original binding")
	}
	// Every semantic seal fact precedes its first byte. A complete surviving
	// prefix does not attest whether this append's original return succeeded.
	// On any error this writer stops all provider actions and closes under lease.
	if c.journal.append("work-seal", "", nil) != nil || c.current(ctx, true) != nil {
		c.close()
		return nil, workRefused("Podman cleanup seal publication")
	}
	return c, nil
}

// Called only from the original Work agent's successful terminal-gate path,
// under the same mutex. Journal bytes or an exit number alone cannot enter it.
func (g *journaledPodman) rejectedWorkCleanupLocked(ownerCtx, actorCtx context.Context) (podmanSealedCleanup, error) {
	if ownerCtx.Err() != nil || g.current(actorCtx) != nil || !g.j.state.work || g.j.state.phase != "running" || g.j.state.pending != "" || g.j.state.execution != "" || g.j.state.resizePending {
		return nil, g.fail()
	}
	if err := g.transitionLocked(actorCtx, podmanContainerPause); err != nil {
		return nil, err
	}
	cleanup, err := g.sealWorkCleanupLocked(ownerCtx)
	if err != nil {
		return nil, err
	}
	if cleanup == nil {
		return nil, Err
	}
	return cleanup, nil
}

func (c *podmanWorkCleanup) current(ctx context.Context, sealed bool) error {
	if c == nil || c.closed || ctx.Err() != nil || c.api == nil || c.journal == nil || c.journal.closed || c.journal.poisoned || c.journal.blocked || !c.journal.current() || c.journal.intent.Binding != c.binding || !c.journal.state.work || c.journal.state.sealed != sealed || c.journal.state.cid != c.cid || c.journal.state.candidate != "" || c.journal.state.parent == nil || c.journal.state.retirement == nil || !reflect.DeepEqual(*c.journal.state.retirement, c.locator) || c.parent == nil || c.parent.identity() != *c.journal.state.parent {
		return Err
	}
	binding, e := makeV2Binding(ctx, c.api, c.binding.Image, c.binding.Transaction)
	if e != nil || binding != c.binding || c.volume != "anv-work-"+c.binding.Transaction {
		return Err
	}
	return nil
}

func (c *podmanWorkCleanup) close() error {
	if c == nil {
		return nil
	}
	if c.closed {
		return c.closeErr
	}
	c.closed = true
	c.closeErr = c.closeNative()
	// Release the transaction lease only after all original native custody is
	// closed. No borrowed descriptor or agent-visible path is involved.
	if j := c.journal; j != nil && !j.closed {
		j.closed = true
		if j.lease != nil {
			c.closeErr = errors.Join(c.closeErr, j.lease.Close())
		}
		if j.base != nil && j.base.root != nil {
			c.closeErr = errors.Join(c.closeErr, j.base.root.Close())
		}
	}
	return c.closeErr
}

func (c *podmanWorkCleanup) closeNative() error {
	if c.nativeClosed {
		return c.nativeCloseErr
	}
	c.nativeClosed = true
	if c.lifetime != nil {
		c.nativeCloseErr = errors.Join(c.nativeCloseErr, c.lifetime.closeChecked())
	}
	if c.parent != nil {
		c.nativeCloseErr = errors.Join(c.nativeCloseErr, c.parent.closeChecked())
	}
	return c.nativeCloseErr
}

func podmanWorkRemoveACK(raw []byte, cid string) error {
	value, e := podmanJSON(raw)
	rows, ok := value.([]any)
	if e != nil || !ok || len(rows) != 1 || !podmanFields(podmanObject(rows[0]), map[string]any{"Id": cid}) {
		return errPodmanMutationUnknown
	}
	if problem, present := podmanObject(rows[0])["Err"]; present && problem != nil {
		return errPodmanMutationUnknown
	}
	return nil
}

func (c *podmanWorkCleanup) retired(ctx context.Context) error {
	if c.current(ctx, true) != nil {
		return Err
	}
	observation, e := observeRetirement(ctx, c.api, c.locator)
	if e != nil || !observation.RetiredSnapshot || c.current(ctx, true) != nil {
		return workRefused("Podman cleanup original domain retirement revalidation")
	}
	return nil
}

func (c *podmanWorkCleanup) remove(ctx context.Context) (err error) {
	stage := "Work cleanup admission"
	var cause error
	defer func() {
		if err != nil {
			// This cleanup context is still live here: its caller stops it only
			// after remove returns. Report status, never infer failure causality.
			if ctx != nil {
				switch ctx.Err() {
				case nil:
					stage += " [context active at refusal]"
				case context.DeadlineExceeded:
					stage += " [context deadline expired at refusal]"
				default:
					stage += " [context cancelled at refusal]"
				}
			} else {
				stage += " [context unavailable at refusal]"
			}
			err = podmanStageFailure(err, stage, cause)
		}
	}()
	if c == nil || c.used || c.current(ctx, true) != nil || c.journal.state.phase != "paused" || c.journal.state.closing || c.journal.state.pending != "" || c.journal.state.execution != "" || c.journal.state.resizePending || c.lifetime == nil {
		return Err
	}
	// The full prefix must contain no previous deletion dispatch boundary.
	stage = "Work cleanup prior deletion exclusion"
	for _, raw := range c.journal.records {
		r, e := podmanJSON(raw)
		if e != nil || podmanObject(r)["kind"] == "container-remove-begin" {
			return Err
		}
	}
	stage = "Work cleanup original container ownership"
	container, e := observePodmanContainer(ctx, c.api, c.binding, c.cid)
	if e != nil || container.presence != podmanPresent || container.state != "paused" || c.lifetime.current(c.locator.Init) != nil || c.parent.current(c.api.provision, c.volume) != nil {
		return Err
	}
	stage = "Work cleanup original init identity"
	pid, e := podmanLivePID(container.inspect, c.cid, true)
	if e != nil || pid != c.locator.Init.PID {
		return Err
	}
	stage = "Work cleanup original volume ownership"
	volume, e := observePodmanVolume(ctx, c.api, c.binding)
	if e != nil || volume.presence != podmanPresent || c.current(ctx, true) != nil {
		return Err
	}
	c.used = true // no second attempt, including a failed local begin publication
	stage = "Work cleanup container remove begin/current"
	if c.journal.append("container-remove-begin", "", nil) != nil || c.current(ctx, true) != nil {
		return Err
	}
	_, raw, e := c.api.operation(ctx, podmanContainerRemove, c.cid, nil)
	stage = "Work cleanup container remove exchange"
	if e != nil {
		cause = e
		return errPodmanMutationUnknown
	}
	stage = "Work cleanup container remove receipt"
	if podmanWorkRemoveACK(raw, c.cid) != nil {
		return errPodmanMutationUnknown
	}
	stage = "Work cleanup container remove acknowledgement binding"
	if c.current(ctx, true) != nil {
		return errPodmanMutationUnknown
	}
	stage = "Work cleanup container remove acknowledgement publication"
	if c.journal.append("container-remove-ack", "", nil) != nil {
		return errPodmanMutationUnknown
	}
	// All observations are read-only. They never re-submit DELETE or turn a
	// lost reply/API absence into successful completion.
	for {
		stage = "Work cleanup original domain retirement"
		retired, e := observeRetirement(ctx, c.api, c.locator)
		if e != nil {
			return Err
		}
		if retired.RetiredSnapshot {
			break
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Err
		case <-timer.C:
		}
	}
	stage = "Work cleanup container absence publication"
	container, e = observePodmanContainer(ctx, c.api, c.binding, c.cid)
	if e != nil || container.presence != podmanAbsent || c.parent.current(c.api.provision, c.volume) != nil || c.current(ctx, true) != nil || c.journal.append("container-absent", "", nil) != nil {
		return Err
	}
	stage = "Work cleanup volume remove begin/current"
	volume, e = observePodmanVolume(ctx, c.api, c.binding)
	if e != nil || volume.presence != podmanPresent || c.parent.current(c.api.provision, c.volume) != nil || c.current(ctx, true) != nil || c.journal.append("volume-remove-begin", "", nil) != nil || c.current(ctx, true) != nil {
		return Err
	}
	// A previous retired snapshot is not a permanent fact. Revalidate after
	// the durable begin and immediately before the sole volume mutation.
	stage = "Work cleanup pre-volume original retirement"
	if c.retired(ctx) != nil {
		return Err
	}
	stage = "Work cleanup volume remove exchange"
	if _, _, e := c.api.operation(ctx, podmanVolumeRemove, c.volume, nil); e != nil || c.current(ctx, true) != nil || c.journal.append("volume-remove-ack", "", nil) != nil {
		cause = e
		return errPodmanMutationUnknown
	}
	stage = "Work cleanup final volume absence/native closure/done"
	volume, e = observePodmanVolume(ctx, c.api, c.binding)
	if e != nil || volume.presence != podmanAbsent || c.parent.absent(c.api.provision, c.volume) != nil || c.current(ctx, true) != nil || c.journal.append("volume-absent", "", nil) != nil || c.retired(ctx) != nil || c.closeNative() != nil || c.journal.append("done", "", nil) != nil || c.current(ctx, true) != nil {
		return Err
	}
	return nil
}
