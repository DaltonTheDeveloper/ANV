package guard

import (
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	a, e := Args(id, []string{"/probe", "--synthetic"})
	if e != nil {
		t.Fatal(e)
	}
	s := strings.Join(a, " ")
	for _, v := range []string{"--network=none", "--cap-drop=ALL", "--read-only", "--user=65534:65534", "--ipc=none", "--cgroupns=private"} {
		if !strings.Contains(s, v) {
			t.Fatal("missing restriction")
		}
	}
	for _, v := range []string{"--mount", "--volume", "--privileged"} {
		if strings.Contains(s, v) {
			t.Fatal("unsafe option")
		}
	}
}
func TestRefuseMutable(t *testing.T) {
	for _, id := range []string{"latest", "alpine:latest", "--privileged", "sha256:bad"} {
		if _, e := Args(id, []string{"/probe"}); e == nil {
			t.Fatal("mutable image accepted")
		}
	}
}
