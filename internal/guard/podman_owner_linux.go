//go:build linux

package guard

import (
	"context"
	"io"
	"strings"

	"golang.org/x/sys/unix"
)

func checkPodmanOwnerPlatform() error {
	var host unix.Utsname
	if !nativeChangesSupported() || unix.Uname(&host) != nil || strings.Contains(strings.ToLower(unix.ByteSliceToString(host.Release[:])), "microsoft") {
		return workRefused("experimental Podman owner requires native rootful Linux; WSL/desktop-owner VM paths unqualified")
	}
	return nil
}

func recoverPodmanOwnerCleanup(ctx context.Context, profile, state, image, transaction string) error {
	return recoverPodmanWorkCleanup(ctx, profile, state, image, transaction)
}

func workPodmanOwnerPTY(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out io.Writer) (WorkPTYResult, error) {
	r, e := workPodmanTTY(ctx, profile, state, image, files, candidates, argv, in, out)
	if e != nil {
		if podmanTransaction("org.anv.run", r.transaction) {
			_, completed := e.(*podmanResultCleanupCompleted)
			e = &PodmanWorkRefusal{Transaction: r.transaction, cause: e, cleanupCompleted: completed}
		}
		return WorkPTYResult{}, e
	}
	if r.code < 0 || r.code >= 125 || r.files == nil {
		return WorkPTYResult{}, Err
	}
	return WorkPTYResult{Files: r.files, GuestExitStatus: &r.code}, nil
}

func workPodmanOwnerBatch(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string) (PodmanFiniteWorkResult, error) {
	r, e := workPodmanBatch(ctx, profile, state, image, files, candidates, argv, nil)
	if e != nil {
		if podmanTransaction("org.anv.run", r.transaction) {
			_, completed := e.(*podmanResultCleanupCompleted)
			e = &PodmanWorkRefusal{Transaction: r.transaction, cause: e, cleanupCompleted: completed}
		}
		return PodmanFiniteWorkResult{}, e
	}
	if ctx.Err() != nil || r.code < 0 || r.code >= 125 || r.files == nil || len(r.out) > execCaptureLimit || len(r.stderr) > execCaptureLimit {
		return PodmanFiniteWorkResult{}, Err
	}
	return PodmanFiniteWorkResult{Files: r.files, Stdout: r.out, Stderr: r.stderr, ExitCode: r.code}, nil
}
