//go:build linux

package guard

import (
	"context"
	"errors"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"strings"
	"testing"
)

func TestApplicationFailureClosedAndSticky(t *testing.T) {
	first := applicationFailureAt("container-create", Err)
	second := applicationFailureAt("close-native", first)
	if second.Error() != Err.Error() || !errors.Is(second, Err) || ApplicationFailureCode(second) != "container-create" || ApplicationFailureCode(applicationFailureAt("private/path/value", nil)) != "unavailable" {
		t.Fatal("closed error/text/chain")
	}
	s := &applicationSession{}
	s.noteFailure("bootstrap-ready-frame")
	s.noteFailure("close-native")
	if s.failureCode("unavailable") != "bootstrap-ready-frame" || ApplicationSessionFailureCode(s) != "bootstrap-ready-frame" {
		t.Fatal("first fence replaced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, e := PrepareApplication(ctx, "private-path", aa.Verified{}, strings.Repeat("a", 32))
	if out != nil || e == nil || e.Error() != Err.Error() || !errors.Is(e, Err) || errors.Is(e, context.Canceled) || ApplicationFailureCode(e) != "guard-entry" {
		t.Fatal("entry class/actions")
	}
}
