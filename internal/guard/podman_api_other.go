//go:build !linux

package guard

import (
	"context"
	"net"
)

func serviceLeaseActive(*podmanServiceRoot) bool              { return false }
func validatePodmanPeer(*podmanServiceRoot, podmanPeer) error { return Err }
func dialPodmanPeer(context.Context, *podmanServiceRoot) (net.Conn, podmanPeer, error) {
	return nil, podmanPeer{}, Err
}
