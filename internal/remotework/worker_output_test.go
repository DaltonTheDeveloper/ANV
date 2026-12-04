package remotework

import (
	"bytes"
	"strings"
	"testing"
)

func TestJournalControlPrefixPreservesGuestStderr(t *testing.T) {
	prefix := "runtime transaction: " + strings.Repeat("a1", 16) + "\n"
	for _, guest := range []string{"", "actual guest stderr\n", prefix + "guest continuation\n", "\x00\xff"} {
		got, e := dockerGuestStderr([]byte(prefix + guest))
		if e != nil || !bytes.Equal(got, []byte(guest)) {
			t.Fatal("exact single control prefix and original guest bytes required")
		}
		x := Result{Files: map[string][]byte{"capability.txt": []byte("public")}, Stderr: got}
		if validCapabilityResult(x, []byte("public")) != (guest == "") {
			t.Fatal("guest stderr must still refuse capability")
		}
	}
	for _, raw := range []string{"", "guest stderr", prefix[:len(prefix)-1], strings.ToUpper(prefix),
		" " + prefix, "unrelated\n" + prefix, strings.Replace(prefix, "a1", "zz", 1), strings.TrimSuffix(prefix, "\n") + "\r\n"} {
		if _, e := dockerGuestStderr([]byte(raw)); e == nil {
			t.Fatal("missing or noncanonical control metadata accepted")
		}
	}
}

func TestCapabilityRequiresOriginalPublicResult(t *testing.T) {
	for _, x := range []Result{{ExitCode: 1}, {Files: map[string][]byte{"capability.txt": []byte("changed")}},
		{Files: map[string][]byte{"capability.txt": []byte("public"), "extra": nil}},
		{Files: map[string][]byte{"capability.txt": []byte("public")}, Stdout: []byte("guest output")}} {
		if validCapabilityResult(x, []byte("public")) {
			t.Fatal("changed capability result accepted")
		}
	}
}
