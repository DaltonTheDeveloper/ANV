package guard

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestPodmanOwnerInvalidInputsHaveNoResultOrInputRead(t *testing.T) {
	for _, tc := range []struct{ profile, state, image string }{
		{"", "state", "sha256:" + strings.Repeat("a", 64)},
		{"profile", "", "sha256:" + strings.Repeat("a", 64)},
		{"profile", "state", "mutable-tag"},
	} {
		r, e := WorkPodmanChangesPTYWithState(context.Background(), tc.profile, tc.state, tc.image, map[string][]byte{"a": {}}, []string{"a"}, []string{"/bin/true"}, unreadableOwnerInput{}, io.Discard)
		if !errors.Is(e, Err) || !reflect.DeepEqual(r, WorkPTYResult{}) {
			t.Fatal("invalid owner input produced usable result", r, e)
		}
		finite, e := WorkPodmanChangesWithState(context.Background(), tc.profile, tc.state, tc.image, map[string][]byte{"a": {}}, []string{"a"}, []string{"/bin/true"})
		if !errors.Is(e, Err) || !reflect.DeepEqual(finite, PodmanFiniteWorkResult{}) {
			t.Fatal("invalid finite owner selection produced usable result", finite, e)
		}
	}
}

func TestPodmanFiniteOwnerPrecancelHasNoResult(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := WorkPodmanChangesWithState(ctx, "not-opened", "not-opened", "sha256:"+strings.Repeat("a", 64), map[string][]byte{"a": {}}, []string{"a"}, []string{"/bin/true"})
	if !errors.Is(e, Err) || !reflect.DeepEqual(r, PodmanFiniteWorkResult{}) {
		t.Fatal("cancelled finite owner returned data", r, e)
	}
}

func TestPodmanCleanupOwnerPreflight(t *testing.T) {
	image, tx := "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 32)
	for _, fields := range [][4]string{{"", "state", image, tx}, {"profile", "", image, tx}, {"profile", "state", "tag", tx}, {"profile", "state", image, "not-a-transaction"}} {
		if e := RecoverPodmanCleanupWithState(context.Background(), fields[0], fields[1], fields[2], fields[3]); !errors.Is(e, Err) {
			t.Fatal("invalid cleanup selection accepted", e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := RecoverPodmanCleanupWithState(ctx, "must-not-open", "must-not-open", image, tx); !errors.Is(e, Err) {
		t.Fatal("cancelled cleanup accepted", e)
	}
}

type unreadableOwnerInput struct{}

func (unreadableOwnerInput) Read([]byte) (int, error) { panic("invalid owner read input") }

func TestPodmanOwnerRefusalIdentityIsDiagnosticOnly(t *testing.T) {
	for _, cause := range []error{Err, errPodmanMutationUnknown, errors.New("private value must not print")} {
		e := &PodmanWorkRefusal{Transaction: strings.Repeat("a", 32), cause: cause}
		if !errors.Is(e, cause) || strings.Contains(e.Error(), "private value") || !strings.Contains(e.Error(), "guest/resources may remain") || !strings.Contains(e.Error(), "automatic Podman recovery unsupported") {
			t.Fatal("retention identity or limitation lost", e)
		}
	}
}
