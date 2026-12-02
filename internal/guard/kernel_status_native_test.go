//go:build linux

package guard

import (
	"os"
	"strings"
	"testing"
)

// Keep the current kernel's unrelated status fields/formatting while replacing
// only policy fields. This is a native parser control, not isolation evidence.
func TestKernelNativeStatusFormattingControl(t *testing.T) {
	b, e := os.ReadFile("/proc/self/status")
	if e != nil {
		t.Fatal(e)
	}
	want := map[string]string{"Uid": "65534\t65534\t65534\t65534", "Gid": "65534\t65534\t65534\t65534", "Groups": "", "CapInh": "0000000000000000", "CapPrm": "0000000000000000", "CapEff": "0000000000000000", "CapBnd": "0000000000000000", "CapAmb": "0000000000000000", "NoNewPrivs": "1", "Seccomp": "2", "NSpid": "1234\t1"}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		key, _, ok := strings.Cut(line, ":")
		if value, yes := want[key]; yes && ok {
			lines[i] = key + ":\t" + value
		}
	}
	if kernelStatus([]byte(strings.Join(lines, "\n"))) != nil {
		t.Fatal("current native status formatting refused")
	}
}
