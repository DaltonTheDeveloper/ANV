package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// Runs only against the actual newly provisioned synthetic rootful service.
// Ordinary native core tests skip this; a parser control is not service proof.
func TestPodmanAuthenticatedAPIService(t *testing.T) {
	name := os.Getenv("ANV_PODMAN_SERVICE_PROFILE")
	if name == "" {
		t.Skip("actual controlled synthetic service required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, name)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	v, e := a.readService(ctx, "version")
	if e != nil {
		t.Fatal("actual request-bound version failed")
	}
	i, e := a.readService(ctx, "info")
	if e != nil {
		t.Fatal("actual request-bound info failed")
	}
	if podmanAPIReadiness(v, i, a.provision) != nil || !regexpContainerID(a.identity) {
		t.Fatal("actual service declaration/identity failed")
	}
	for _, fault := range []string{"peer-pid", "peer-birth", "socket", "attempt", "generation", "profile"} {
		t.Run(fault, func(t *testing.T) {
			peer, attempt, profile := a.peer, append([]byte{}, a.attempt...), a.provision.profile
			switch fault {
			case "peer-pid":
				a.peer.PID = os.Getpid()
			case "peer-birth":
				a.peer.Birth = "0"
			case "socket":
				a.peer.Socket = "changed"
			case "attempt":
				a.attempt = bytes.Repeat([]byte("x"), len(a.attempt))
			case "generation":
				a.provision.profile.Generation = "changed"
			case "profile":
				a.provision.profile.Kind = "foreign"
			}
			_, err := a.readService(ctx, "info")
			a.peer, a.attempt, a.provision.profile = peer, attempt, profile
			if err == nil {
				t.Fatal("changed bound authority accepted")
			}
		})
	}
	if _, e := a.readService(ctx, "../secrets"); e == nil {
		t.Fatal("unlisted API admitted")
	}
	if a.current(ctx) != nil {
		t.Fatal("restored independent expectations no longer valid")
	}
	observation, _ := json.Marshal(map[string]any{"classification": "AUTHENTICATED_READ_ONLY_SERVICE_API_ONLY", "identity_sha256": a.identity, "peer": a.peer, "raw_version": json.RawMessage(v), "raw_info": json.RawMessage(i), "same_authenticated_request_connection": true, "changed_authority_refused": true, "workspace_admission": false, "kernel_workspace_acceptance": false})
	fmt.Println("ANV_AUTHENTICATED_API_OBSERVATION=" + string(observation))
}
