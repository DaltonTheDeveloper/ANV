//go:build !linux

package guard

import (
	"context"
	"io"
)

func checkPodmanOwnerPlatform() error {
	return workRefused("experimental Podman owner requires native rootful Linux; this owner platform is unqualified")
}

func workPodmanOwnerPTY(context.Context, string, string, string, map[string][]byte, []string, []string, io.Reader, io.Writer) (WorkPTYResult, error) {
	return WorkPTYResult{}, Err
}

func workPodmanOwnerBatch(context.Context, string, string, string, map[string][]byte, []string, []string) (PodmanFiniteWorkResult, error) {
	return PodmanFiniteWorkResult{}, Err
}
