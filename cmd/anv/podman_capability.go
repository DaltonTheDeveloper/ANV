package main

import (
	"context"
	"io"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

const podmanCapabilityMessage = "native Linux Podman reviewed workspace capability/cleanup check passed; synthetic data only; full backend qualification incomplete\n"

// Closed owner adapter, never an agent-selected callback or runtime plugin.
func runPodmanCapabilityCheck(ctx context.Context, args []string, state, profile string, out io.Writer, check func(context.Context, string, string, string) error) error {
	if ctx.Err() != nil || len(args) != 2 || args[0] != "backend-check-changes" || state == "" || profile == "" || check == nil {
		return guard.Err
	}
	if !strings.HasPrefix(args[1], "sha256:") || !canonicalWorkDigest(strings.TrimPrefix(args[1], "sha256:")) {
		return guard.Err
	}
	ctx, cancel := context.WithTimeout(ctx, reviewedWorkSessionLimit)
	defer cancel()
	if e := check(ctx, profile, state, args[1]); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	n, e := io.WriteString(out, podmanCapabilityMessage)
	if e == nil && n != len(podmanCapabilityMessage) {
		return io.ErrShortWrite
	}
	if e != nil {
		return e
	}
	return ctx.Err()
}
