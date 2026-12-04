//go:build linux

package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type rejectedCleanupFixture struct {
	removes, closes     int
	removeErr, closeErr error
	t                   *testing.T
}

func (f *rejectedCleanupFixture) remove(ctx context.Context) error {
	f.removes++
	d, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || time.Until(d) <= 0 || time.Until(d) > 25*time.Second {
		f.t.Fatal("cleanup context not independently bounded")
	}
	return f.removeErr
}
func (f *rejectedCleanupFixture) close() error { f.closes++; return f.closeErr }

func TestPodmanRejectedCleanupClosesOnEveryOutcome(t *testing.T) {
	for _, mode := range []string{"complete", "wrong-proof", "unknown-remove", "close-error"} {
		t.Run(mode, func(t *testing.T) {
			f := &rejectedCleanupFixture{t: t}
			var policy error = &podmanRejectedTerminal{id: strings.Repeat("a", 64), code: 130}
			if mode == "wrong-proof" {
				policy = Err
			}
			if mode == "unknown-remove" {
				f.removeErr = errPodmanMutationUnknown
			}
			if mode == "close-error" {
				f.closeErr = errors.New("private closure error")
			}
			e := finishRejectedPodmanCleanup(f, policy)
			var completed *podmanResultCleanupCompleted
			if e == nil || !errors.Is(e, Err) && !errors.Is(e, errPodmanMutationUnknown) || strings.Contains(e.Error(), "private") {
				t.Fatal("cleanup outcome", e)
			}
			if errors.As(e, &completed) != (mode == "complete") || f.closes != 1 || f.removes != (map[bool]int{true: 0, false: 1}[mode == "wrong-proof"]) {
				t.Fatal("cleanup/result proof or ownership", f, e)
			}
			if mode == "unknown-remove" && !errors.Is(e, errPodmanMutationUnknown) {
				t.Fatal("unknown deletion was settled", e)
			}
		})
	}
}

func TestPodmanRejectedCleanupCannotUseExpiredOrUnownedState(t *testing.T) {
	for _, cancelOwner := range []bool{false, true} {
		owner, cancel := context.WithCancel(context.Background())
		defer cancel()
		if cancelOwner {
			cancel()
		}
		calls := 0
		g := &journaledPodman{cancel: func() { calls++ }}
		g.mu.Lock()
		cap, e := g.rejectedWorkCleanupLocked(owner, context.Background())
		g.mu.Unlock()
		if cap != nil || !errors.Is(e, Err) || !g.failed || calls != 1 {
			t.Fatal("metadata/expired state gained a cleanup grant", cap, e, calls)
		}
	}
}
