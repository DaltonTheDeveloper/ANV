//go:build !linux

package remotework

import (
	"context"
	"io"
)

func serveAgentPTY(context.Context, string, agentPTYHello, io.Reader, io.Writer, func() (string, string, string, error)) error {
	return Err
}
func ServeAgentPTYChild(context.Context) error { return Err }
