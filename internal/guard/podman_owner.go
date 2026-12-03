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
	Transaction      string
	cause            error
	cleanupCompleted bool
}

func (e *PodmanWorkRefusal) Error() string {
	if e.cleanupCompleted {
		return fmt.Sprintf("%v; Podman transaction %s returned no result; exact cleanup completed; no reviewed files or guest status returned", podmanStageFailure(Err, "Podman result policy refusal", nil), e.Transaction)
	}
	label := "Podman owner refused"
	if errors.Is(e.cause, errPodmanMutationUnknown) {
		label = "Podman mutation outcome unresolved"
	}
	closed := podmanStageFailure(Err, label, e.cause)
	return fmt.Sprintf("%v; Podman transaction %s returned no result; retain the selected profile/runtime state; guest/resources may remain; automatic Podman recovery unsupported", closed, e.Transaction)
}
func (e *PodmanWorkRefusal) Unwrap() error { return e.cause }

// CleanupCompleted reports only the original checked cleanup path, never a
// receipt reconstructed from a retained transaction or error text.
func (e *PodmanWorkRefusal) CleanupCompleted() bool { return e != nil && e.cleanupCompleted }

type podmanResultCleanupCompleted struct{}

func (*podmanResultCleanupCompleted) Error() string {
	return "guard refused: terminal exit outside reviewed result range; cleanup completed without a result"
}
func (*podmanResultCleanupCompleted) Unwrap() error { return Err }

// CheckPodmanOwnerPlatform checks only the current owner platform. It is not
// backend, VM, cancellation-cleanup or full-product qualification.
func CheckPodmanOwnerPlatform() error { return checkPodmanOwnerPlatform() }

// PodmanFiniteWorkResult is returned only after verified finite completion and
// exact normal cleanup. Captured guest output is bounded; it is not an owner
// completion message or permission to export a patch without revalidation.
type PodmanFiniteWorkResult struct {
	Files          map[string][]byte
	Stdout, Stderr []byte
	ExitCode       int
}

// WorkPodmanChangesWithState gives the guest fixed empty stdin. It never reads
// the owner's input, vault or unlock key. Unknown/cancelled outcomes return no
// files, status or captured output and confer no new cleanup/recovery authority.
func WorkPodmanChangesWithState(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string) (PodmanFiniteWorkResult, error) {
	if checkPodmanOwnerPlatform() != nil || ctx.Err() != nil || profile == "" || state == "" || !imageID.MatchString(image) || !validChangeCandidates(files, candidates) {
		return PodmanFiniteWorkResult{}, workRefused("experimental Podman finite owner requires native rootful Linux, explicit profile/state/image and reviewed candidates")
	}
	return workPodmanOwnerBatch(ctx, profile, state, image, files, candidates, argv)
}

// RecoverPodmanCleanupWithState consumes only an existing unspent complete
// normal-work cleanup seal. It cannot adopt active/unknown work, retry a begun
// deletion or recover files, captured output or a guest status.
func RecoverPodmanCleanupWithState(ctx context.Context, profile, state, image, transaction string) error {
	if checkPodmanOwnerPlatform() != nil || ctx.Err() != nil || profile == "" || state == "" || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		return workRefused("experimental Podman cleanup-only recovery requires native rootful Linux and explicit profile/state/image/transaction")
	}
	return recoverPodmanOwnerCleanup(ctx, profile, state, image, transaction)
}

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
