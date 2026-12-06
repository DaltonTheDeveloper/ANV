package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestPodmanAPIAttemptCanonicalBinding(t *testing.T) {
	generation := strings.Repeat("a", 32)
	valid := []byte("ANV-PODMAN-SERVICE-ATTEMPT-1\n" + generation + "\n" + strings.Repeat("b", 32) + "\n")
	if !serviceAttemptValid(valid, generation) {
		t.Fatal("canonical control")
	}
	for _, bad := range [][]byte{nil, bytes.TrimSpace(valid), append(append([]byte{}, valid...), '\n'), bytes.ReplaceAll(valid, []byte("ATTEMPT-1"), []byte("ATTEMPT-2")), bytes.ReplaceAll(valid, []byte(strings.Repeat("b", 32)), []byte("../foreign"))} {
		if serviceAttemptValid(bad, generation) {
			t.Fatal("ambiguous attempt accepted")
		}
	}
	if serviceAttemptValid(valid, strings.Repeat("c", 32)) {
		t.Fatal("changed generation accepted")
	}
}

func TestPodmanAPIVersionAndHostDeclarations(t *testing.T) {
	p := &podmanServiceRoot{path: "/tmp/private", profile: serviceSyntaxFixture()}
	_, info := serviceReadinessFixture(p)
	var host map[string]any
	json.Unmarshal(info, &host)
	host["host"].(map[string]any)["serviceIsRemote"] = false
	info, _ = json.Marshal(host)
	m := map[string]any{"Version": "4.9.3", "Os": "linux", "Arch": p.profile.Arch, "Components": []any{map[string]any{"Name": "Podman Engine", "Version": "4.9.3", "Details": map[string]any{"APIVersion": "4.9.3", "Os": "linux", "Arch": p.profile.Arch}}}}
	b, _ := json.Marshal(m)
	if podmanAPIReadiness(b, info, p) != nil {
		t.Fatal("raw API declaration control")
	}
	for _, fault := range []string{"missing", "version", "native", "duplicate-engine", "api", "foreign-root", "client-derived-remote"} {
		t.Run(fault, func(t *testing.T) {
			var v, i map[string]any
			json.Unmarshal(b, &v)
			json.Unmarshal(info, &i)
			switch fault {
			case "missing":
				delete(v, "Components")
			case "version":
				v["Version"] = "4.9.4"
			case "native":
				v["Arch"] = "foreign"
			case "duplicate-engine":
				v["Components"] = append(v["Components"].([]any), v["Components"].([]any)[0])
			case "api":
				v["Components"].([]any)[0].(map[string]any)["Details"].(map[string]any)["APIVersion"] = "unknown"
			case "foreign-root":
				i["store"].(map[string]any)["graphRoot"] = "/another-service"
			case "client-derived-remote":
				i["host"].(map[string]any)["serviceIsRemote"] = true
			}
			vb, _ := json.Marshal(v)
			ib, _ := json.Marshal(i)
			if podmanAPIReadiness(vb, ib, p) == nil {
				t.Fatal("unsupported API declarations accepted")
			}
		})
	}
}

func TestPodmanAPINativeOperatorRefusal(t *testing.T) {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		t.Skip("refusal requires nonroot or unsupported native OS")
	}
	if CheckPodmanService(context.Background(), t.TempDir()) == nil {
		t.Fatal("unsupported operator admitted")
	}
}
