package guard

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Real selected service/native epoch plus private metadata storage only. This
// uses a distinct transaction and submits no resource/exec request for it.
func proveV2IntentMetadata(t *testing.T, ctx context.Context, a *podmanAPI, image, resourceTX string) map[string]bool {
	t.Helper()
	tx := "a" + resourceTX[1:]
	if tx == resourceTX {
		tx = "b" + resourceTX[1:]
	}
	if tx == resourceTX {
		t.Fatal("metadata/resource transaction collision")
	}
	b, e := makeV2Binding(ctx, a, image, tx)
	if e != nil {
		t.Fatal("actual live V2 binding", e)
	}
	again, e := makeV2Binding(ctx, a, image, tx)
	if e != nil || again != b {
		t.Fatal("actual changed V2 binding", e)
	}
	dir := filepath.Join(t.TempDir(), "v2-intent-metadata")
	if InitRuntimeState(dir) != nil {
		t.Fatal("private metadata root")
	}
	j, e := createV2Journal(dir, b)
	if e != nil {
		t.Fatal("actual-bound intent storage", e)
	}
	defer j.close()
	if loaded, e := loadV2Journal(dir, b); e == nil {
		loaded.close()
		t.Fatal("active V2 metadata lease ignored")
	}
	if old, e := createWorkJournal(dir, b.Service, b.Image, tx); e == nil {
		old.close()
		t.Fatal("V1 same-TX reservation admitted")
	}
	j.close()
	bad := b
	bad.Boot = "a" + b.Boot[1:]
	if bad.Boot == b.Boot {
		bad.Boot = "b" + b.Boot[1:]
	}
	if loaded, e := loadV2Journal(dir, bad); e == nil {
		loaded.close()
		t.Fatal("changed epoch binding admitted")
	}
	if old, e := loadWorkJournal(dir, tx); e == nil {
		old.close()
		t.Fatal("V2 intent became V1 authority")
	}
	loaded, e := loadV2Journal(dir, b)
	if e != nil {
		t.Fatal("actual-bound metadata reopen", e)
	}
	defer loaded.close()
	if !loaded.recovered || loaded.state.phase != "intent" || loaded.append("volume-start", "", nil) == nil || len(loaded.records) != 1 {
		t.Fatal("recovered metadata resumed allocation")
	}
	if _, e := os.Lstat(filepath.Join(dir, loaded.recordName(1))); !os.IsNotExist(e) {
		t.Fatal("refused mode published started record")
	}
	return map[string]bool{"actual_service_and_native_epoch_binding": true, "distinct_metadata_transaction": true, "active_lease_refused": true, "common_v1_reservation_refused": true, "changed_epoch_refused": true, "v1_authority_refused": true, "reopened_intent_cleanup_only": true, "no_resource_started_record_published": true}
}
