package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// Only a disposable managed-service fixture with a generated public image and
// independently reserved transaction invokes this. No project/source/auth input.
func TestPodmanAuthenticatedLifecycle(t *testing.T) {
	profile, image, transaction := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_OPERATIONS_IMAGE"), os.Getenv("ANV_PODMAN_OPERATIONS_TRANSACTION")
	if image == "" && transaction == "" {
		t.Skip("actual source-free controlled lifecycle fixture required")
	}
	if profile == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		t.Fatal("incomplete actual lifecycle fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	w, e := newPodmanLifecycle(a, image, transaction)
	if e != nil {
		t.Fatal(e)
	}
	checks := map[string]bool{}
	observations := []kernelMeasurement{}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if w.volumeAttempted || w.containerAttempted {
			if e := w.remove(cleanup); e != nil {
				t.Error("exact lifecycle cleanup unresolved", e)
			}
		}
		b, _ := json.Marshal(map[string]any{"classification": "AUTHENTICATED_SOURCE_FREE_LIFECYCLE_ONLY", "transaction": transaction, "container": w.cid, "volume": w.volume, "checks": checks, "kernel_measurements": observations, "unknown_create_retained": w.volumeAttempted && !w.volumeAcknowledged || w.containerAttempted && !w.containerAcknowledged, "workspace_admission": false})
		fmt.Println("ANV_PODMAN_OPERATIONS_OBSERVATION=" + string(b))
	}()
	if e := w.create(ctx); e != nil {
		// This fixture owns only generated public metadata; retain its actual
		// shape on failure, before exact cleanup, to qualify native differences.
		if w.containerAcknowledged {
			if b, e := a.readContainer(ctx, w.cid); e == nil {
				t.Log("synthetic created metadata", string(b))
			}
		}
		t.Fatal("actual direct lifecycle create", e)
	}
	checks["typed_image_volume_container_create_and_prestart_policy"] = true
	if w.create(ctx) == nil {
		t.Fatal("same create instance retried")
	}
	collision, _ := newPodmanLifecycle(a, image, transaction)
	if collision.create(ctx) == nil || collision.volumeAttempted || collision.containerAttempted || w.owned(ctx) != nil {
		t.Fatal("existing resources adopted/modified")
	}
	checks["existing_resources_refused_unchanged"] = true
	if e := w.transition(ctx, podmanContainerStart); e != nil {
		t.Fatal("actual direct start", e)
	}
	workspace := kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: transaction}
	var identity *kernelIdentity
	measure := func(frozen bool) {
		t.Helper()
		m, e := a.kernelCheck(ctx, w.cid, workspace, identity, frozen)
		if e != nil {
			t.Fatal("direct lifecycle native measurement", e)
		}
		observations = append(observations, m)
		if identity == nil {
			copy := m.Identity
			identity = &copy
		}
	}
	measure(false)
	for _, fault := range []string{"transaction", "image", "name", "mountpoint", "cid"} {
		old := *w
		switch fault {
		case "transaction":
			w.transaction = strings.Repeat("e", 32)
		case "image":
			w.image = strings.Repeat("e", 64)
		case "name":
			w.name = "anv-" + strings.Repeat("e", 32)
		case "mountpoint":
			w.mountpoint += "-foreign"
		case "cid":
			w.cid = strings.Repeat("e", 64)
		}
		e := w.transition(ctx, podmanContainerPause)
		*w = old
		if e == nil {
			t.Fatal("changed independent ownership accepted", fault)
		}
	}
	measure(false)
	checks["changed_resource_expectations_refused_without_pause"] = true
	if e := w.transition(ctx, podmanContainerPause); e != nil {
		t.Fatal("actual direct pause", e)
	}
	measure(true)
	if e := w.transition(ctx, podmanContainerUnpause); e != nil {
		t.Fatal("actual direct unpause", e)
	}
	measure(false)
	if e := w.transition(ctx, podmanContainerPause); e != nil {
		t.Fatal("actual direct final pause", e)
	}
	measure(true)
	checks["actual_authenticated_transitions_same_native_process"] = true
	if e := w.transition(ctx, podmanContainerUnpause); e != nil {
		t.Fatal("actual direct cleanup unpause", e)
	}
	if e := w.remove(ctx); e != nil {
		t.Fatal("actual direct exact removal/absence", e)
	}
	checks["exact_container_then_volume_removal_and_absence"] = true
}
