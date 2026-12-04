package guard

import (
	"bytes"
	"context"
)

const podmanCapabilityText = "ANV reviewed workspace capability control\n"

type podmanCapabilityRunner func(context.Context, string, string, string, map[string][]byte, []string, []string) (PodmanFiniteWorkResult, error)

// CheckPodmanChanges exercises the existing finite owner path with generated
// public text only. It never accepts project inputs, a vault/key, an input
// stream or an arbitrary program. Failure preserves the original refusal and
// confers no additional cleanup, restart, retry or recovery authority.
func CheckPodmanChanges(ctx context.Context, profile, state, image string) error {
	return checkPodmanChangesUsing(ctx, profile, state, image, WorkPodmanChangesWithState)
}

func checkPodmanChangesUsing(ctx context.Context, profile, state, image string, work podmanCapabilityRunner) error {
	if ctx.Err() != nil || profile == "" || state == "" || !imageID.MatchString(image) || work == nil {
		return Err
	}
	r, e := work(ctx, profile, state, image,
		map[string][]byte{"capability.txt": []byte(podmanCapabilityText)},
		[]string{"capability.txt", "optional.txt"}, []string{"/bin/sleep", "0"})
	if e != nil {
		return e
	}
	if ctx.Err() != nil || r.ExitCode != 0 || len(r.Files) != 1 || !bytes.Equal(r.Files["capability.txt"], []byte(podmanCapabilityText)) || len(r.Stdout) != 0 || len(r.Stderr) != 0 {
		return Err
	}
	return nil
}
