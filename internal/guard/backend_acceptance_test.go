package guard

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// Uses an actual daemon response from the synthetic image supplied by the
// existing acceptance harness. Missing fields model unsupported API schemas;
// changing JSON here never launches a privileged or unconstrained container.
func TestRealDockerInspectionAndOwnershipRefusals(t *testing.T) {
	image := os.Getenv("ANV_TEST_IMAGE")
	if image == "" {
		t.Skip("real synthetic image supplied by make verify-isolation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := newDockerClient(t.TempDir())
	args, e := client.args(image, []string{"/probe"})
	if e != nil {
		t.Fatal(e)
	}
	transaction := strings.Repeat("d", 32)
	args = append(append(append([]string{}, args[:len(args)-1]...), "--label=org.anv.run="+transaction), image)
	b, e := client.command(ctx, args...).Output()
	if e != nil {
		t.Fatal("synthetic create failed")
	}
	cid := strings.TrimSpace(string(b))
	if !regexpContainerID(cid) {
		t.Fatal("invalid created identity")
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if client.command(cleanup, "rm", "--force", cid).Run() != nil {
			t.Error("exact fixture cleanup failed")
		}
	}()
	b, e = client.command(ctx, "inspect", cid).Output()
	if e != nil {
		t.Fatal("inspect failed")
	}
	if validateDockerInspection(b, nil, "", "") != nil {
		t.Fatal("real constrained positive inspect control refused")
	}
	if owned, e := ownedContainer(ctx, client, cid, transaction, cid); e != nil || owned != cid {
		t.Fatal("owned positive control refused")
	}
	if _, e := ownedContainer(ctx, client, cid, "wrong-transaction", cid); e == nil {
		t.Fatal("foreign label accepted")
	}
	if _, e := ownedContainer(ctx, client, cid, transaction, strings.Repeat("0", 64)); e == nil {
		t.Fatal("changed immutable identity accepted")
	}
	for _, field := range []string{"Memory", "NanoCpus", "PidsLimit", "Privileged", "PublishAllPorts", "PidMode", "UTSMode"} {
		var actual []map[string]json.RawMessage
		if json.Unmarshal(b, &actual) != nil || len(actual) != 1 {
			t.Fatal("invalid actual inspect response")
		}
		var host map[string]json.RawMessage
		if json.Unmarshal(actual[0]["HostConfig"], &host) != nil {
			t.Fatal("missing HostConfig")
		}
		if _, ok := host[field]; !ok {
			t.Fatalf("positive engine omitted required %s", field)
		}
		delete(host, field)
		actual[0]["HostConfig"], _ = json.Marshal(host)
		altered, _ := json.Marshal(actual)
		if validateDockerInspection(altered, nil, "", "") == nil {
			t.Errorf("missing %s accepted", field)
		}
	}
}
