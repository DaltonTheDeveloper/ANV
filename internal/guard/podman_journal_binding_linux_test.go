//go:build linux

package guard

import "testing"

func TestV2JournalNativeBootEpoch(t *testing.T) {
	a, e := nativeJournalEpoch()
	if e != nil || !regexpContainerID(a) {
		t.Fatal("native procfs epoch", e)
	}
	b, e := nativeJournalEpoch()
	if e != nil || a != b {
		t.Fatal("epoch changed")
	}
}
