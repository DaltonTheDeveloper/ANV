//go:build !linux

package guard

import (
	"context"
	"testing"
)

func proveRetirementTreeControls(t *testing.T, _ context.Context, _ *podmanAPI, _ retirementLocator) map[string]bool {
	t.Helper()
	t.Fatal("native cgroup2 fixture requires Linux")
	return nil
}
