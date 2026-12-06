package guard

import (
	"context"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

// ApplicationSession is deliberately unrelated to Work or agent capabilities.
// It has no file, output, execution-status, resume or recovery API.
type ApplicationSession interface {
	Bootstrap() aa.BootstrapRequest
	Current(context.Context) bool
	Run(context.Context, aa.SelectedValues) (bool, error)
	Close() error
}

func PrepareApplication(ctx context.Context, state string, v aa.Verified, nonce string) (ApplicationSession, error) {
	return prepareApplication(ctx, state, v, nonce)
}
