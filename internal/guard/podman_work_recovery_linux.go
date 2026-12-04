//go:build linux

package guard

// Only a complete unspent normal-Work seal is eligible here. This loader never
// constructs journaledPodman, reopens selected files or creates a Work result.
import (
	"context"
	"reflect"
)

func recoverPodmanWorkCleanup(ctx context.Context, profile, state, image, transaction string) (err error) {
	if !nativeChangesSupported() || ctx.Err() != nil || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		return Err
	}
	api, e := newPodmanAPI(ctx, profile)
	if e != nil {
		return e
	}
	defer func() {
		if api.provision.root.Close() != nil {
			err = workRefused("Podman recovery API handle closure")
		}
	}()
	binding, e := makeV2Binding(ctx, api, image, transaction)
	if e != nil {
		return e
	}
	j, e := loadV2Journal(state, binding)
	if e != nil {
		return e
	}
	defer j.close()
	if !j.recovered || j.poisoned || j.blocked || !j.current() || !j.state.work || !j.state.sealed || j.state.phase != "paused" || j.state.pending != "" || j.state.execution != "" || j.state.resizePending || j.state.closing || j.state.done || j.state.candidate != "" || j.state.parent == nil || j.state.retirement == nil {
		return workRefused("Podman recovery requires an unspent complete cleanup seal")
	}
	for _, raw := range j.records {
		value, e := podmanJSON(raw)
		if e != nil || podmanObject(value)["kind"] == "container-remove-begin" {
			return workRefused("Podman deletion boundary already present")
		}
	}
	container, e := observePodmanContainer(ctx, api, binding, j.state.cid)
	if e != nil || container.presence != podmanPresent || container.state != "paused" {
		return workRefused("Podman recovery strict original present state")
	}
	locator := *j.state.retirement
	workspace := kernelWorkspace{Name: "anv-work-" + transaction, Label: "org.anv.run", Transaction: transaction}
	// Fresh read-only native measurement validates the recorded identity claim.
	// Its data descriptor is never used for contents and must close before any
	// first DELETE. It cannot restore original Work or selected-path authority.
	_, session, e := api.holdKernel(ctx, j.state.cid, workspace, &locator.Init, true)
	if e != nil {
		return e
	}
	defer session.close()
	actual, e := captureNativeRetirement(binding, j.state.cid, locator.Init, session.lifetime)
	parent, parentOK := session.parent.(podmanCleanupParent)
	lifetime, lifetimeOK := session.lifetime.(podmanCleanupLifetime)
	if e != nil || !reflect.DeepEqual(actual, locator) || !parentOK || !lifetimeOK || parent.identity() != *j.state.parent {
		return workRefused("Podman recovery native locator and parent binding")
	}
	c := &podmanWorkCleanup{api: api, journal: j, binding: binding, cid: j.state.cid,
		volume: workspace.Name, locator: locator, parent: parent, lifetime: lifetime}
	data := session.data
	session.closed = true
	session.data, session.parent, session.lifetime = nil, nil, nil
	defer func() {
		if c.close() != nil {
			err = workRefused("Podman recovery cleanup handle closure")
		}
	}()
	if data == nil || data.Close() != nil || c.current(ctx, true) != nil {
		return workRefused("Podman recovery data closure")
	}
	return c.remove(ctx)
}
