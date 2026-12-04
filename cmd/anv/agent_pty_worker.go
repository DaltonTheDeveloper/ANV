package main

import (
	"context"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
)

// Only the fixed worker's owned FD protocol can admit this root Linux child.
// No public argv, environment credential, SSH option or fallback is accepted.
func runAgentPTYWorker(ctx context.Context, args []string) error {
	if len(args) != 1 || args[0] != "remote-agent-pty-worker" {
		return remotework.Err
	}
	return remotework.ServeAgentPTYChild(ctx)
}
