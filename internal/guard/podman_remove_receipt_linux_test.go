//go:build linux

package guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// HTTP/JSON success remains insufficient: a Work removal needs its original
// exact CID and an error-free singleton receipt. These are never patched up
// from API absence or retried after a missing ACK.
func TestPodmanRemoveReceiptStillRequired(t *testing.T) {
	cid := strings.Repeat("b", 64)
	for _, raw := range []string{
		fmt.Sprintf(`[{"Id":%q,"Err":null}]`, cid),
		fmt.Sprintf(`[{"Id":%q}]`, cid),
		fmt.Sprintf(`[{"Id":%q,"Err":null}]`, strings.Repeat("c", 64)),
		fmt.Sprintf(`[{"Id":%q,"Err":"synthetic daemon refusal"}]`, cid),
		fmt.Sprintf(`[{"Id":%q,"Err":null},{"Id":%q,"Err":null}]`, cid, cid),
		`[]`, `{}`, `null`,
	} {
		dial, attempts := operationWire(t, operationResponse(200, raw), nil)
		status, body, e := podmanExchange(context.Background(), podmanContainerRemove, cid, nil, dial, func(context.Context) error { return nil })
		if e != nil || status != 200 || string(body) != raw || attempts.Load() != 1 {
			t.Fatal("receipt fixture did not reach unchanged Work validator", e)
		}
		e = podmanWorkRemoveACK(body, cid)
		valid := raw == fmt.Sprintf(`[{"Id":%q,"Err":null}]`, cid) || raw == fmt.Sprintf(`[{"Id":%q}]`, cid)
		if valid && e != nil || !valid && !errors.Is(e, errPodmanMutationUnknown) {
			t.Fatal("wrong, errored or ambiguous receipt gained acknowledgement", raw)
		}
	}
}

func TestPodmanRemovePreCancelledDoesNotDispatch(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	dial, attempts := operationWire(t, operationResponse(200, "[]"), nil)
	if _, _, e := podmanExchange(ctx, podmanContainerRemove, strings.Repeat("b", 64), nil, dial, func(context.Context) error { return nil }); e == nil || attempts.Load() != 0 {
		t.Fatal("pre-cancelled removal dispatched")
	}
}
