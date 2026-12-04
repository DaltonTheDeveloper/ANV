package guard

// Internal read-only evidence only. A retired snapshot is not an action barrier,
// provider receipt, journal ACK, cleanup permission or proof of memory erasure.
import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

const retirementDomain = "ANV-NATIVE-RETIREMENT-LOCATOR-1"
const retirementLimit = 16384
const retirementDepth = 16

type retirementNode struct {
	Relative string            `json:"relative"`
	Identity nativeDirIdentity `json:"identity"`
}
type retirementLocator struct {
	Domain  string            `json:"domain"`
	Binding v2Binding         `json:"binding"`
	CID     string            `json:"container_id"`
	Init    kernelIdentity    `json:"init"`
	Root    nativeDirIdentity `json:"cgroup_root"`
	MountID uint64            `json:"cgroup_mount_id"`
	Nodes   []retirementNode  `json:"cgroup_nodes"`
}
type retirementObservation struct {
	InitRetired     bool   `json:"init_retired"`
	Domain          string `json:"domain"` // populated, empty or absent; errors are Unknown
	RetiredSnapshot bool   `json:"retired_snapshot"`
}

func canonicalBirth(s string) bool {
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n > 0 && strconv.FormatUint(n, 10) == s
}
func retirementPaths(i kernelIdentity, cid string) ([]string, error) {
	if i.PID <= 1 || int64(i.PID) > 2147483647 || !canonicalBirth(i.Birth) {
		return nil, Err
	}
	p, e := kernelCgroup([]byte("0::"+i.Cgroup+"\n"), cid)
	if e != nil || p != i.Cgroup {
		return nil, Err
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(parts) == 0 || len(parts) > retirementDepth {
		return nil, Err
	}
	paths := make([]string, len(parts))
	for n := range parts {
		paths[n] = strings.Join(parts[:n+1], "/")
	}
	return paths, nil
}
func (l retirementLocator) valid() bool {
	paths, e := retirementPaths(l.Init, l.CID)
	if e != nil || l.Domain != retirementDomain || !l.Binding.valid() || !l.Root.approved(false) || l.MountID == 0 || len(paths) != len(l.Nodes) {
		return false
	}
	seen := map[uint64]bool{l.Root.Inode: true}
	for n, node := range l.Nodes {
		if node.Relative != paths[n] || !node.Identity.approved(false) || node.Identity.Device != l.Root.Device || seen[node.Identity.Inode] {
			return false
		}
		seen[node.Identity.Inode] = true
	}
	return true
}
func parseRetirementLocator(raw []byte) (retirementLocator, error) {
	var l retirementLocator
	if len(raw) == 0 || len(raw) > retirementLimit {
		return l, Err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&l) != nil || !l.valid() {
		return retirementLocator{}, Err
	}
	b, e := json.Marshal(l)
	if e != nil || !bytes.Equal(raw, b) {
		return retirementLocator{}, Err
	}
	return l, nil
}

// This requires independently owned lifecycle state and an original strict live
// session; neither a candidate CID nor caller-supplied cgroup path is captured.
func (w *podmanLifecycle) captureRetirement(ctx context.Context, s *kernelSession, paused bool) (retirementLocator, error) {
	if w == nil || s == nil || s.api != w.api || s.id != w.cid || s.workspace != (kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: w.transaction}) || w.owned(ctx) != nil {
		return retirementLocator{}, Err
	}
	if _, e := s.check(ctx, paused); e != nil {
		return retirementLocator{}, Err
	}
	// Lifecycle/API inspection uses Podman's bare digest; the persisted binding
	// deliberately requires the canonical immutable image ID with its prefix.
	image := "sha256:" + w.image
	b, e := makeV2Binding(ctx, w.api, image, w.transaction)
	if e != nil {
		return retirementLocator{}, workRefused("retirement live service/image binding")
	}
	l, e := captureNativeRetirement(b, w.cid, s.identity, s.lifetime)
	if e != nil {
		return retirementLocator{}, e
	}
	if !l.valid() || s.held(ctx) != nil || w.owned(ctx) != nil {
		return retirementLocator{}, Err
	}
	end, e := makeV2Binding(ctx, w.api, image, w.transaction)
	if e != nil || end != b {
		return retirementLocator{}, Err
	}
	return l, nil
}

// The API is independently selected. Serialized metadata cannot select a
// service, endpoint, profile or platform. No container API or mutation is used.
func observeRetirement(ctx context.Context, a *podmanAPI, l retirementLocator) (retirementObservation, error) {
	if !l.valid() {
		return retirementObservation{}, Err
	}
	b, e := makeV2Binding(ctx, a, l.Binding.Image, l.Binding.Transaction)
	if e != nil || b != l.Binding {
		return retirementObservation{}, Err
	}
	o, e := observeNativeRetirement(l)
	if e != nil {
		return retirementObservation{}, e
	}
	end, e := makeV2Binding(ctx, a, b.Image, b.Transaction)
	if e != nil || end != b {
		return retirementObservation{}, Err
	}
	return o, nil
}

// Read only the known numeric PID's bounded stat to compare birth. If reused,
// no further metadata from that process is read and no signal is ever sent.
func retirementStat(raw []byte, pid int, birth string) (bool, error) {
	if pid <= 1 || !canonicalBirth(birth) || len(raw) == 0 || len(raw) > 16384 || !bytes.HasPrefix(raw, []byte(strconv.Itoa(pid)+" (")) {
		return false, Err
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return false, Err
	}
	f := strings.Fields(string(raw[end+1:]))
	if len(f) < 20 || len(f) > 64 || len(f[0]) != 1 || !strings.ContainsAny(f[0], "RSDZTtXxKWPI") || !canonicalBirth(f[19]) {
		return false, Err
	}
	return f[19] != birth || strings.ContainsAny(f[0], "ZXx"), nil
}
func retirementEvents(raw []byte) (bool, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return false, Err
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "populated" && f[0] != "frozen" || f[1] != "0" && f[1] != "1" {
			return false, Err
		}
		if _, exists := values[f[0]]; exists {
			return false, Err
		}
		values[f[0]] = f[1]
	}
	if len(values) != 2 {
		return false, Err
	}
	return values["populated"] == "0", nil
}

// Numeric PID ENOENT is useful only on the full native proc mapping without
// hidepid concealment. Root UID alone does not prove a visibility capability.
func retirementProcMount(raw []byte, device string) error {
	if len(raw) == 0 || len(raw) > 131072 || device == "" {
		return Err
	}
	found := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(l) < 6 || len(r) != 3 {
			return Err
		}
		if l[4] != "/proc" {
			continue
		}
		found++
		if l[3] != "/" || l[2] != device || r[0] != "proc" {
			return Err
		}
		for _, options := range []string{l[5], r[2]} {
			values, e := kernelOptions(options)
			if e != nil {
				return Err
			}
			if v, exists := values["hidepid"]; exists && v != "0" {
				return Err
			}
		}
	}
	if found != 1 {
		return Err
	}
	return nil
}
