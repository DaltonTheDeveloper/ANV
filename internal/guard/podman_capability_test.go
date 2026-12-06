package guard

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPodmanCapabilityFixedPublicInputsAndResult(t *testing.T) {
	for _, mode := range []string{"success", "changed", "missing", "extra", "optional", "exit", "stdout", "stderr", "mutated-input", "cancel", "refusal", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			image := "sha256:" + strings.Repeat("a", 64)
			cause := error(Err)
			if mode == "unknown" {
				cause = &PodmanWorkRefusal{Transaction: strings.Repeat("b", 32), cause: errPodmanMutationUnknown}
			}
			calls := 0
			e := checkPodmanChangesUsing(ctx, "private-profile", "private-state", image, func(got context.Context, p, s, i string, files map[string][]byte, candidates, argv []string) (PodmanFiniteWorkResult, error) {
				calls++
				if got != ctx || p != "private-profile" || s != "private-state" || i != image || len(files) != 1 || string(files["capability.txt"]) != "ANV reviewed workspace capability control\n" || !reflect.DeepEqual(candidates, []string{"capability.txt", "optional.txt"}) || !reflect.DeepEqual(argv, []string{"/bin/sleep", "0"}) {
					t.Fatal("capability accepted variable owner/agent input")
				}
				r := PodmanFiniteWorkResult{Files: map[string][]byte{"capability.txt": []byte("ANV reviewed workspace capability control\n")}}
				switch mode {
				case "changed":
					r.Files["capability.txt"] = []byte("changed\n")
				case "missing":
					r.Files = nil
				case "extra":
					r.Files["extra.txt"] = nil
				case "optional":
					r.Files["optional.txt"] = nil
				case "exit":
					r.ExitCode = 7
				case "stdout":
					r.Stdout = []byte("untrusted")
				case "stderr":
					r.Stderr = []byte("untrusted")
				case "mutated-input":
					files["capability.txt"][0] = 'X'
					r.Files = files
				case "cancel":
					cancel()
				case "refusal", "unknown":
					return r, cause
				}
				return r, nil
			})
			if calls != 1 || (mode == "success") != (e == nil) {
				t.Fatal("capability result or repeat", mode, e, calls)
			}
			if (mode == "refusal" || mode == "unknown") && e != cause {
				t.Fatal("original typed refusal replaced", e)
			}
			if mode == "unknown" && (!errors.Is(e, errPodmanMutationUnknown) || !strings.Contains(e.Error(), "retain the selected profile/runtime state")) {
				t.Fatal("unknown outcome lost")
			}
		})
	}
}

func TestPodmanCapabilityPreflightRejectsBeforeWork(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		p, s, i string
		cancel  bool
	}{{"", "state", image, false}, {"profile", "", image, false}, {"profile", "state", "mutable:tag", false}, {"profile", "state", image, true}} {
		ctx, cancel := context.WithCancel(context.Background())
		if tc.cancel {
			cancel()
		}
		e := checkPodmanChangesUsing(ctx, tc.p, tc.s, tc.i, func(context.Context, string, string, string, map[string][]byte, []string, []string) (PodmanFiniteWorkResult, error) {
			t.Fatal("invalid capability dispatched")
			return PodmanFiniteWorkResult{}, nil
		})
		cancel()
		if e == nil {
			t.Fatal("invalid capability accepted")
		}
	}
	if checkPodmanChangesUsing(context.Background(), "profile", "state", image, nil) == nil {
		t.Fatal("nil runner accepted")
	}
}
