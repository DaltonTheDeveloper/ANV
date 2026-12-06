package guard

import (
	"errors"
	"fmt"
	"testing"
)

func TestOnlineFailureCodesClosedObservationOnly(t *testing.T) {
	for _, test := range []struct {
		err           error
		phase, detail string
	}{
		{nil, "unavailable", "unavailable"},
		{errors.New("sk-private /private/path"), "unavailable", "unavailable"},
		{fmt.Errorf("private wrapper: %w", &OnlineRefusal{Phase: "agent-exec", Detail: "capability-exit", Transaction: "private"}), "agent-exec", "capability-exit"},
		{&OnlineRefusal{Phase: "private", Detail: "sk-private"}, "unavailable", "unavailable"},
	} {
		phase, detail := OnlineFailureCodes(test.err)
		if phase != test.phase || detail != test.detail {
			t.Fatal("unclosed failure codes")
		}
	}
}
