package guard

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPodmanWorkFailureObservesWithoutChangingRefusal(t *testing.T) {
	private := errors.New("synthetic-private-provider-error")
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	began := time.Now().Add(-2 * time.Second)
	lower := podmanWorkFailureAt(private, ctx, "collect-candidates", "post-native", began, began)
	base := workRefused("Podman Work frozen candidate collection")
	err := podmanCandidateFailure(base, lower, ctx, "frozen-candidates", began)
	err = podmanWorkFailureAt(err, ctx, "frozen-candidates", "none", began, began)
	facts := PodmanWorkFailureCodes(err)
	if err.Error() != base.Error() || !errors.Is(err, Err) || errors.Is(err, private) || errors.Is(err, context.DeadlineExceeded) || facts == nil || facts.Fence != "post-native" || facts.Phase != "frozen-candidates" || facts.Context != "deadline" || facts.ElapsedMS < 2000 || facts.RemainingMS != 0 {
		t.Fatal("original outer refusal membership/text or fixed context changed")
	}
	raw, _ := json.Marshal(facts)
	if strings.Contains(string(raw), "private") {
		t.Fatal("raw cause leaked")
	}
	facts.Fence = "private-mutation"
	if PodmanWorkFailureCodes(err).Fence != "post-native" {
		t.Fatal("observation aliases error")
	}
	if podmanWorkFailureAt(base, ctx, "private-phase", "none", began, began) != base {
		t.Fatal("unknown label retained")
	}
	for _, mutate := range []func(*PodmanWorkFailureFacts){
		func(f *PodmanWorkFailureFacts) { f.Fence = "private" },
		func(f *PodmanWorkFailureFacts) { f.Context = "private" },
		func(f *PodmanWorkFailureFacts) { f.PhaseMS = -1 },
		func(f *PodmanWorkFailureFacts) { f.ElapsedMS = 86400001 },
		func(f *PodmanWorkFailureFacts) { f.RemainingMS = -2 },
	} {
		copy := *PodmanWorkFailureCodes(err)
		mutate(&copy)
		if copy.Valid() {
			t.Fatal("unknown/unbounded fact accepted")
		}
	}
}

func TestPodmanWorkFailureCancellationAndFiniteBounds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	now := time.Now()
	facts := PodmanWorkFailureCodes(podmanWorkFailureAt(Err, ctx, "agent", "none", now.Add(-48*time.Hour), now.Add(time.Hour)))
	if facts == nil || facts.Context != "cancelled" || facts.ElapsedMS != 86400000 || facts.PhaseMS != 0 || facts.RemainingMS != -1 {
		t.Fatal("time/context domain not bounded")
	}
	if PodmanWorkFailureCodes(nil) != nil || PodmanWorkFailureCodes(Err) != nil {
		t.Fatal("invented observation")
	}
	completed := &podmanResultCleanupCompleted{}
	if podmanWorkFailureAt(completed, ctx, "rejected-cleanup", "none", now, now) != completed {
		t.Fatal("exact checked cleanup handoff type changed")
	}
	if boundedWorkMillis(time.Duration(1<<63-1)) != 86400000 {
		t.Fatal("large duration overflow")
	}
}
