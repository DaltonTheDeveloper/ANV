package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The actual managed discovery fixture provides only its generated writer CID
// and its known expected phase. No owner project or arbitrary public CID command.
func TestPodmanNativeKernelMeasurement(t *testing.T) {
	profile, id, phase := os.Getenv("ANV_PODMAN_SERVICE_PROFILE"), os.Getenv("ANV_PODMAN_KERNEL_CID"), os.Getenv("ANV_PODMAN_KERNEL_PHASE")
	if profile == "" && id == "" && phase == "" {
		t.Skip("actual controlled synthetic writer required")
	}
	if profile == "" || !regexpContainerID(id) || phase != "running" && phase != "frozen" && phase != "permissive" && phase != "observer-namespace" && phase != "volume-mode" {
		t.Fatal("incomplete actual kernel fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a, e := newPodmanAPI(ctx, profile)
	if e != nil {
		t.Fatal(e)
	}
	defer a.close()
	workspace := kernelWorkspace{Name: os.Getenv("ANV_PODMAN_KERNEL_VOLUME"), Label: "org.anv.discovery", Transaction: os.Getenv("ANV_PODMAN_KERNEL_TRANSACTION")}
	measurement, e := a.kernelCheck(ctx, id, workspace, nil, phase == "frozen" || phase == "volume-mode")
	if phase == "observer-namespace" || phase == "volume-mode" {
		want := "native observer/service namespace mapping"
		if phase == "volume-mode" {
			want = "native memory volume metadata"
		}
		if e == nil || !strings.Contains(e.Error(), want) {
			t.Fatal("actual native fault did not reach expected refusal", phase, e)
		}
		fmt.Println("ANV_KERNEL_OBSERVATION={\"phase\":\"" + phase + "\",\"actual_native_fault_refused\":true,\"workspace_admission\":false}")
		return
	}
	if phase == "permissive" {
		if e == nil || !strings.Contains(e.Error(), "native kernel ") {
			t.Fatal("actual permissive control passed kernel policy")
		}
		fmt.Println("ANV_KERNEL_OBSERVATION={\"phase\":\"permissive\",\"actual_host_measurement_refused\":true,\"workspace_admission\":false}")
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	if len(measurement.Checks) != 8 {
		t.Fatal("incomplete native kernel checks")
	}
	for _, ok := range measurement.Checks {
		if !ok {
			t.Fatal("native kernel check failed")
		}
	}
	if _, e := a.kernelCheck(ctx, id, workspace, &measurement.Identity, phase == "frozen"); e != nil {
		t.Fatal("same process binding refused")
	}
	for _, fault := range []string{"pid", "birth", "cgroup"} {
		expected := measurement.Identity
		switch fault {
		case "pid":
			expected.PID++
		case "birth":
			expected.Birth = "0"
		case "cgroup":
			expected.Cgroup = "/foreign"
		}
		if _, e := a.kernelCheck(ctx, id, workspace, &expected, phase == "frozen"); e == nil {
			t.Fatal("changed expected kernel identity accepted", fault)
		}
	}
	if _, e := a.kernelCheck(ctx, id, workspace, &measurement.Identity, phase != "frozen"); e == nil {
		t.Fatal("wrong actual freezer phase accepted")
	}
	observation, _ := json.Marshal(map[string]any{"phase": phase, "measurement": measurement, "changed_expected_identity_refused": true, "wrong_actual_frozen_phase_refused": true, "workspace_admission": false})
	fmt.Println("ANV_KERNEL_OBSERVATION=" + string(observation))
}
