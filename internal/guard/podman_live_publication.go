package guard

// A process-local association for LOCAL journal IO, never an action barrier or
// a recovered capability. Full API/native request/result gates stay separate.
import (
	"context"
	"os"
	"path"
	"reflect"
)

type podmanLivePublication struct {
	journal  *v2Journal
	api      *podmanAPI
	session  *kernelSession
	data     *os.File
	lifetime kernelLifetime
	parent   volumeParentCustody
	identity volumeParentIdentity
	locator  retirementLocator
	closed   bool
}

// Ownership is independent of live eligibility. Close exactly the originally
// captured handles even after a local association mismatch; never close a
// substituted field or lose the original handles by dropping the live seal.
func (g *journaledPodman) closeLocal() {
	if p := g.owned; p != nil {
		g.session, g.j = p.session, p.journal
		if p.closed {
			return
		}
		p.closed = true
		p.session.closed = true
		p.lifetime.close()
		p.data.Close()
		p.parent.close()
		p.journal.close()
		return
	}
	// Before successful native-start capture, the ordinary fields own custody.
	if g.session != nil {
		g.session.close()
	}
	if g.j != nil {
		g.j.close()
	}
}

func sameLiveHandle(a, b any) bool {
	x, y := reflect.ValueOf(a), reflect.ValueOf(b)
	return x.IsValid() && y.IsValid() && x.Kind() == reflect.Pointer && y.Kind() == reflect.Pointer && x.Type() == y.Type() && x.Type().Elem().Size() > 0 && !x.IsNil() && x.Pointer() == y.Pointer()
}

// Pure association checks. A true result is not a current/native-policy check.
func (g *journaledPodman) liveMatches() bool {
	if g == nil || g.closed || g.failed || g.live == nil || g.live != g.owned || g.live.closed || g.w == nil || g.w.api == nil || g.w.api.provision == nil || !g.w.journaled || g.j == nil || g.session == nil {
		return false
	}
	p, s, j, w := g.live, g.session, g.j, g.w
	if p.journal != j || p.api != w.api || p.session != s || s.api != w.api || s.service != g.binding.Service || w.api.identity != g.binding.Service || s.closed || s.data == nil || p.data != s.data || !sameLiveHandle(p.lifetime, s.lifetime) || !sameLiveHandle(p.parent, s.parent) {
		return false
	}
	if j.closed || j.poisoned || j.recovered || j.blocked || j.intent.Binding != g.binding || !j.state.provider || j.state.sealed || j.state.candidate != "" || j.state.closing || j.state.done || j.state.containerAbsent || j.state.volumeAbsent || j.state.parent == nil || j.state.retirement == nil {
		return false
	}
	if w.transaction != g.binding.Transaction || "sha256:"+w.image != g.binding.Image || w.name != "anv-"+w.transaction || w.volume != "anv-work-"+w.transaction || w.mountpoint != path.Join(w.api.provision.path, "graph/volumes", w.volume, "_data") || !w.containerAcknowledged || !w.volumeAcknowledged {
		return false
	}
	if s.id != w.cid || j.state.cid != w.cid || p.locator.CID != w.cid || !regexpContainerID(w.cid) || s.workspace != (kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: w.transaction}) || p.locator.Binding != g.binding || p.locator.Init != s.identity {
		return false
	}
	return p.identity == *j.state.parent && p.identity == s.parent.identity() && reflect.DeepEqual(p.locator, *j.state.retirement)
}

// Fresh binding, complete journal and original held custody on BOTH sides of
// local IO. No resource HTTP snapshot is taken here. The unchanged full native
// gates must run before request bytes and after ACK before results/next action.
func (g *journaledPodman) liveCurrent(ctx context.Context) error {
	if g == nil || g.closed || g.failed || ctx.Err() != nil || g.lifetime == nil || g.lifetime.Err() != nil || g.j == nil || g.j.closed || g.j.poisoned || g.j.recovered || g.j.blocked || !g.liveMatches() {
		return Err
	}
	if !g.j.current() {
		g.j.poison()
		return Err
	}
	b, e := makeV2Binding(ctx, g.w.api, g.binding.Image, g.binding.Transaction)
	if e != nil || b != g.binding || g.session.held(ctx) != nil || ctx.Err() != nil || g.lifetime.Err() != nil || !g.liveMatches() {
		return Err
	}
	return nil
}

func livePublicationKind(kind string) bool {
	switch kind {
	case "exec-create-begin", "exec-create-ack", "exec-start-begin", "exec-terminal-ack", "pause-begin", "pause-ack", "unpause-begin", "unpause-ack":
		return true
	}
	return false
}

func (g *journaledPodman) publishLive(ctx context.Context, kind, execution string) error {
	if g == nil {
		return Err
	}
	if !livePublicationKind(kind) || g.liveCurrent(ctx) != nil {
		return g.fail()
	}
	var e error
	if kind == "exec-create-ack" {
		e = g.j.appendExecCreated(execution)
	} else if execution != "" {
		e = Err
	} else {
		e = g.j.append(kind, "", nil)
	}
	if e != nil || g.liveCurrent(ctx) != nil {
		return g.fail()
	}
	return nil
}
