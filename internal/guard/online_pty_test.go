package guard

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestOnlinePTYClosedModeAndRefusalWithholdsResult(t *testing.T) {
	valid := []string{"/usr/local/libexec/anv-codex-agent-pty", "--task", "Edit this public app"}
	if !validOnlinePTYArgv(valid) {
		t.Fatal("fixed interactive positive")
	}
	for _, argv := range [][]string{{"/usr/local/libexec/anv-codex-agent", "--task", "public"}, {"/bin/sh", "-c", "public"}, {valid[0], "--auth", "public"}, {valid[0], "--task", ""}, {valid[0], "--task", strings.Repeat("x", 12001)}, {valid[0], "--task", "bad\x00arg"}} {
		if validOnlinePTYArgv(argv) {
			t.Fatal("unreviewed interactive intent")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, e := WorkOnlineChangesPTYWithState(ctx, "unopened", "sha256:"+strings.Repeat("a", 64), map[string][]byte{"main.txt": []byte("public\n")}, []string{"main.txt"}, valid, OnlinePolicy{}, LimitedProviderAuth{}, strings.NewReader("not a terminal"), io.Discard, io.Discard)
	if e == nil || result.Files != nil || result.GuestExitStatus != nil || result.Transaction != "" {
		t.Fatal("refusal gained result")
	}
}
