package guard

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// PodmanWorkRefusal carries only a nonsecret transaction identifier, never
// result files or status. It is not a recovery, adoption or deletion grant.
type PodmanWorkRefusal struct {
	Transaction string
	cause       error
}

func (e *PodmanWorkRefusal) Error() string {
	label := "Podman owner refused"
	if errors.Is(e.cause, errPodmanMutationUnknown) {
		label = "Podman mutation outcome unresolved"
	}
	closed := podmanStageFailure(Err, label, e.cause)
	return fmt.Sprintf("%v; Podman transaction %s returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported", closed, e.Transaction)
}
func (e *PodmanWorkRefusal) Unwrap() error { return e.cause }

// CheckPodmanOwnerPlatform checks only the current owner platform. It is not
// backend, VM, cancellation-cleanup or full-product qualification.
func CheckPodmanOwnerPlatform() error { return checkPodmanOwnerPlatform() }

// WorkPodmanChangesPTYWithState is an explicit experimental native owner path.
// It never reads a vault/unlock key or falls back to another runtime. Cancellation
// and unknown outcomes retain the profile/state and withhold files and status.
// Complete active-cancellation cleanup remains unsupported.
func WorkPodmanChangesPTYWithState(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out io.Writer) (WorkPTYResult, error) {
	if checkPodmanOwnerPlatform() != nil || ctx.Err() != nil || profile == "" || state == "" || !imageID.MatchString(image) || !validChangeCandidates(files, candidates) {
		return WorkPTYResult{}, workRefused("experimental Podman owner requires native rootful Linux, explicit profile/state/image and reviewed candidates")
	}
	return workPodmanOwnerPTY(ctx, profile, state, image, files, candidates, argv, in, out)
}
