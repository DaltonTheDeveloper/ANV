package guard

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRealCancellation(t *testing.T) {
	id := os.Getenv("ANV_TEST_IMAGE")
	if id == "" {
		t.Skip("real container fixture supplied by make verify-isolation")
	}
	config := t.TempDir()
	list := func() string {
		t.Helper()
		b, e := command(context.Background(), config, "ps", "--all", "--quiet", "--filter=label=org.anv.run").Output()
		if e != nil {
			t.Fatal("cannot inspect fixture containers")
		}
		return strings.TrimSpace(string(b))
	}
	before := list()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out bytes.Buffer
	if Run(ctx, id, []string{"/probe", "hang"}, &out, io.Discard) == nil {
		t.Fatal("cancelled run succeeded")
	}
	if !strings.Contains(out.String(), "started") {
		t.Fatal("probe did not reach its running positive control")
	}
	if list() != before {
		t.Fatal("cancelled container was not removed")
	}
}
