package guard

import (
	"context"
	"os"
	"runtime"
)

func makeV2Binding(ctx context.Context, a *podmanAPI, image, transaction string) (v2Binding, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || a == nil || a.provision == nil || a.current(ctx) != nil || kernelNamespaceMapping(a.peer.PID) != nil {
		return v2Binding{}, Err
	}
	epoch, e := nativeJournalEpoch()
	if e != nil {
		return v2Binding{}, Err
	}
	b := v2Binding{Domain: v2JournalDomain, Version: 2, Backend: "podman", Policy: v2JournalPolicy, Service: a.identity, Boot: epoch, ProfileRoot: a.provision.profile.Root, Graph: a.provision.profile.Roles["graph"], Image: image, Transaction: transaction}
	end, e := nativeJournalEpoch()
	if e != nil || end != epoch || !b.valid() || a.current(ctx) != nil {
		return v2Binding{}, Err
	}
	return b, nil
}
