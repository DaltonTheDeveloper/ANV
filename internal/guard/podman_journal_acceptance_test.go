package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The actual original live locator is stored unchanged, but the model prefix
// below is intentionally retrospective/synthetic. No mutation is submitted by
// this helper; it cannot qualify durable provider ordering or an action barrier.
func proveV2NativeLocatorMetadata(t *testing.T, ctx context.Context, a *podmanAPI, locator retirementLocator, parent volumeParentIdentity) (retirementLocator, map[string]bool) {
	t.Helper()
	b, e := makeV2Binding(ctx, a, locator.Binding.Image, locator.Binding.Transaction)
	if e != nil || b != locator.Binding {
		t.Fatal("captured locator independent current binding", e)
	}
	dir := filepath.Join(t.TempDir(), "native-locator-metadata-only")
	if InitRuntimeState(dir) != nil {
		t.Fatal("native locator private root")
	}
	j, e := createV2Journal(dir, b)
	if e != nil {
		t.Fatal("native locator metadata intent", e)
	}
	defer j.close()
	for _, kind := range []string{"volume-start", "volume-ack", "container-start", "container-ack", "start-begin"} {
		cid := ""
		if kind == "container-ack" {
			cid = locator.CID
		}
		if e := j.append(kind, cid, nil); e != nil {
			t.Fatal("synthetic metadata prefix", kind, e)
		}
	}
	if e := j.appendNativeStart(&parent, &locator); e != nil {
		t.Fatal("actual captured locator storage", e)
	}
	want, _ := json.Marshal(locator)
	if len(j.records) != 7 || j.state.retirement == nil {
		t.Fatal("native locator publication not observed")
	}
	j.close()
	loaded, e := loadV2Journal(dir, b)
	if e != nil {
		t.Fatal("native locator exact reopen", e)
	}
	defer loaded.close()
	got, e := loaded.recordedRetirement()
	raw, _ := json.Marshal(got)
	if e != nil || !bytes.Equal(raw, want) || loaded.state.parent == nil || *loaded.state.parent != parent {
		t.Fatal("captured locator or parent changed after reopen", e)
	}
	if !loaded.recovered || loaded.appendNativeStart(&parent, &got) == nil || loaded.append("exec-begin", "", nil) == nil || loaded.poisoned || len(loaded.records) != 7 {
		t.Fatal("native locator reopen granted Work")
	}
	end, e := makeV2Binding(ctx, a, b.Image, b.Transaction)
	if e != nil || end != b {
		t.Fatal("changed native locator storage binding", e)
	}
	return got, map[string]bool{"actual_original_live_capture": true, "same_known_cid_parent_and_binding": true, "exclusive_private_publication": true, "exact_locator_reopened_after_writer_close": true, "recovered_work_and_native_ack_refused": true, "synthetic_model_prefix_not_provider_order": true}
}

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
