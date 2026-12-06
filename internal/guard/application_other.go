//go:build !linux

package guard

import (
	"context"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

func prepareApplication(context.Context, string, aa.Verified, string) (ApplicationSession, error) {
	return nil, Err
}
