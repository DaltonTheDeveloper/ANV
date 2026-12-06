package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

// A closed host adapter, never a plugin or an agent-provided recovery hook.
func runPodmanCleanupRecovery(ctx context.Context, args []string, state, profile string, out io.Writer, recoverCleanup func(context.Context, string, string, string, string) error) error {
	if ctx.Err() != nil || len(args) != 3 || args[0] != "work-recover" || state == "" || profile == "" {
		return guard.Err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if e := recoverCleanup(ctx, profile, state, args[1], args[2]); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	// A writer failure can occur after removal already completed. A footer is
	// not an additional grant and a spent journal cannot be replayed.
	receipt := fmt.Sprintf("Podman cleanup-only recovery completed for transaction %s; no files, output or guest status recovered\n", args[2])
	n, e := io.WriteString(out, receipt)
	if e == nil && n != len(receipt) {
		return io.ErrShortWrite
	}
	return e
}
