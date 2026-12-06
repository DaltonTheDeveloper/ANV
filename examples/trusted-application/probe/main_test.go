package main

import (
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

func TestSyntheticProbeSelectionContrastsWithoutExecution(t *testing.T) {
	challenge := strings.Repeat("a", 32)
	a := []string{applicationapproval.FixedPATH, "APP_A=" + syntheticValue("A", challenge)}
	b := []string{applicationapproval.FixedPATH, "APP_B=" + syntheticValue("B", challenge)}
	if !selectedEnvironment(a, "A", challenge) || !selectedEnvironment(b, "B", challenge) {
		t.Fatal("synthetic selected positive")
	}
	for _, bad := range [][]string{{applicationapproval.FixedPATH}, b, {applicationapproval.FixedPATH, "APP_A=wrong"}, {applicationapproval.FixedPATH, a[1], b[1]}, {"PATH=/unreviewed", a[1]}, {applicationapproval.FixedPATH, "app_a=" + syntheticValue("A", challenge)}, {applicationapproval.FixedPATH, a[1], "OWNER_UNLOCK=must-be-absent"}} {
		if selectedEnvironment(bad, "A", challenge) {
			t.Fatal("missing/wrong/unselected/ambient/alias value accepted")
		}
	}
	if !strings.Contains(syntheticValue("A", challenge), "\r\n") || !strings.Contains(syntheticValue("A", challenge), "雪") || syntheticValue("A", challenge) == syntheticValue("B", challenge) {
		t.Fatal("multiline UTF8 contrast lost")
	}
}

func TestProbePublicArgumentsAreExactAndBounded(t *testing.T) {
	args := []string{"--case", "A", "--challenge", strings.Repeat("b", 32), "--hold-ms", "60000"}
	which, challenge, hold, ok := probeArguments(args)
	if !ok || which != "A" || challenge != args[3] || hold != time.Minute {
		t.Fatal("public probe args")
	}
	for _, bad := range [][]string{nil, args[:3], append(append([]string{}, args...), "extra"), {"--case", "C", "--challenge", args[3]}, {"--case", "A", "--challenge", strings.Repeat("B", 32)}, {"--case", "A", "--challenge", args[3], "--hold-ms", "060"}, {"--case", "A", "--challenge", args[3], "--hold-ms", "60001"}} {
		if _, _, _, valid := probeArguments(bad); valid {
			t.Fatal("ambiguous/secret-like probe argv accepted")
		}
	}
}
