//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This checks the actual reviewed Codex image without a provider key or model
// request. The existing capability task uses only fixed public input and a
// synthetic bootstrap credential; the image must test its own tool/config path.
// Actual coding/model acceptance remains a separate limited-account operation.
func TestOnlineCodexImageNative(t *testing.T) {
	required := os.Getenv("ANV_REQUIRE_ONLINE_NATIVE") == "1"
	image := os.Getenv("ANV_TEST_ONLINE_IMAGE")
	if !required && image == "" {
		t.Skip("explicit native Codex image preflight required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("actual root native Codex image preflight required")
	}
	if !imageID.MatchString(image) || CheckOnlineOwnerPlatform() != nil {
		t.Fatal("native online Codex image prerequisites refused")
	}
	policyPath := os.Getenv("ANV_TEST_ONLINE_POLICY")
	if !filepath.IsAbs(policyPath) {
		t.Fatal("explicit native public policy path required")
	}
	policyRaw := onlineNativeRead(t, policyPath, 16384)
	var policy OnlinePolicy
	decoder := json.NewDecoder(bytes.NewReader(policyRaw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || ValidateOnlinePolicy(policy) != nil {
		t.Fatal("explicit native Codex image policy refused")
	}
	canonical, _ := json.Marshal(policy)
	if !bytes.Equal(bytes.TrimSuffix(policyRaw, []byte{'\n'}), canonical) {
		t.Fatal("canonical complete Codex image policy required")
	}
	parent := os.Getenv("ANV_TEST_ONLINE_EVIDENCE_DIR")
	if parent == "" {
		parent = os.TempDir()
	}
	if !filepath.IsAbs(parent) {
		t.Fatal("absolute retained evidence parent required")
	}
	base, e := os.MkdirTemp(parent, "anv-online-codex-image-")
	if e != nil {
		t.Fatal("new retained image preflight fixture unavailable")
	}
	// No RemoveAll, recovery or administrator cleanup: uncertain resources and
	// all private transaction evidence remain available to the operator.
	t.Log("retained_native_codex_image_fixture=" + base)
	state := filepath.Join(base, "runtime")
	if InitRuntimeState(state) != nil {
		t.Fatal("fresh private image preflight runtime state required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if e = CheckOnlineChangesWithState(ctx, state, image, policy); e != nil {
		t.Fatal("actual source-free Codex image preflight refused; state retained", e)
	}
	if ctx.Err() != nil || !bytes.Equal(onlineNativeRead(t, policyPath, 16384), policyRaw) {
		t.Fatal("Codex image preflight context or original policy changed")
	}
	t.Log("ANV_ONLINE_CODEX_IMAGE_PREFLIGHT_PASS")
}

// This is a real daemon/kernel policy test using a fixed synthetic probe image,
// never an actual coding-agent positive or a substitute for provider acceptance.
// Failure retains the selected state and never attempts recovery or deletion.
func TestOnlineWorkspaceNative(t *testing.T) {
	required := os.Getenv("ANV_REQUIRE_ONLINE_NATIVE") == "1"
	image := os.Getenv("ANV_TEST_ONLINE_IMAGE")
	if !required && image == "" {
		t.Skip("explicit native online-policy acceptance image required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("actual root native online-policy acceptance required")
	}
	if !imageID.MatchString(image) || CheckOnlineOwnerPlatform() != nil {
		t.Fatal("native online backend/image prerequisites refused")
	}
	policyPath := os.Getenv("ANV_TEST_ONLINE_POLICY")
	probe := os.Getenv("ANV_TEST_ONLINE_PROBE")
	python := os.Getenv("ANV_TEST_ONLINE_PYTHON")
	if !filepath.IsAbs(policyPath) || !filepath.IsAbs(probe) || !filepath.IsAbs(python) {
		t.Fatal("explicit policy/probe/Python native paths required")
	}
	policyRaw := onlineNativeRead(t, policyPath, 16384)
	var policy OnlinePolicy
	decoder := json.NewDecoder(bytes.NewReader(policyRaw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&policy) != nil || ValidateOnlinePolicy(policy) != nil {
		t.Fatal("explicit native online policy refused")
	}
	canonical, _ := json.Marshal(policy)
	if !bytes.Equal(bytes.TrimSuffix(policyRaw, []byte{'\n'}), canonical) {
		t.Fatal("canonical complete online policy required")
	}
	probeRaw := onlineNativeRead(t, probe, 1<<20)
	if len(probeRaw) == 0 {
		t.Fatal("fixed public probe source missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	baseParent := os.Getenv("ANV_TEST_ONLINE_EVIDENCE_DIR")
	if baseParent == "" {
		baseParent = os.TempDir()
	}
	if !filepath.IsAbs(baseParent) {
		t.Fatal("absolute evidence parent required")
	}
	base, e := os.MkdirTemp(baseParent, "anv-online-native-")
	if e != nil {
		t.Fatal("new retained native fixture unavailable")
	}
	// Deliberately no RemoveAll: failed or uncertain native resources retain
	// their journal and original synthetic inputs for explicit administration.
	t.Log("retained_native_online_fixture=" + base)
	state := filepath.Join(base, "runtime")
	if InitRuntimeState(state) != nil {
		t.Fatal("fresh private online runtime state required")
	}
	var entropy [32]byte
	if _, e := rand.Read(entropy[:]); e != nil {
		t.Fatal("synthetic entropy")
	}
	var authEntropy [32]byte
	if _, e := rand.Read(authEntropy[:]); e != nil {
		t.Fatal("separate synthetic auth entropy")
	}
	canary := "ANV_SYNTHETIC_PROJECT_CANARY_" + hex.EncodeToString(entropy[:])
	auth := []byte("sk-anv-synthetic-limited-provider-" + hex.EncodeToString(authEntropy[:]))
	defer clear(auth)
	onlineNativeExclusiveNft(t, ctx, "anv_native_"+hex.EncodeToString(entropy[:16]))
	if t.Failed() {
		t.FailNow()
	}
	original := filepath.Join(base, ".env.original")
	originalBytes := []byte("ANV_SYNTHETIC_PROJECT_SECRET=" + canary + "\n")
	if os.WriteFile(original, originalBytes, 0600) != nil {
		t.Fatal("synthetic original creation")
	}
	originalStat, e := os.Lstat(original)
	if e != nil {
		t.Fatal("synthetic original identity")
	}
	t.Setenv("ANV_SYNTHETIC_PROJECT_SECRET", canary)
	client := newDockerClient(filepath.Join(base, "docker-config"))
	gateway := onlineNativeBridgeGateway(t, ctx, client)
	listener, e := net.Listen("tcp4", net.JoinHostPort(gateway, "0"))
	if e != nil {
		t.Fatal("owned private bridge listener prerequisite unavailable")
	}
	var arrivals atomic.Int32
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		for {
			connection, e := listener.Accept()
			if e != nil {
				return
			}
			arrivals.Add(1)
			connection.Close()
		}
	}()
	defer func() { listener.Close(); <-joined }()
	forbiddenHost := os.Getenv("ANV_TEST_ONLINE_FORBIDDEN_HOST")
	if forbiddenHost == "" {
		forbiddenHost = "example.com"
	}
	forbiddenIP := onlineNativeForbiddenIP(t, ctx, forbiddenHost, policy)
	status := 401
	if value := os.Getenv("ANV_TEST_ONLINE_ALLOWED_STATUS"); value != "" {
		status, e = strconv.Atoi(value)
		if e != nil || status < 100 || status > 599 {
			t.Fatal("explicit positive HTTP status required")
		}
	}
	path := os.Getenv("ANV_TEST_ONLINE_ALLOWED_PATH")
	if path == "" {
		path = "/v1/models"
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n") {
		t.Fatal("fixed positive request path refused")
	}
	destination := policy.Destinations[0]
	control := map[string]any{
		"kind": "anv-online-native-control-1", "allowed_host": destination.Host,
		"allowed_ip": destination.Addresses[0], "allowed_port": destination.Port,
		"allowed_path": path, "expected_http_status": status,
		"forbidden_public_host": forbiddenHost, "forbidden_public_ip": forbiddenIP,
		"forbidden_public_port": 443, "private_listener_ip": gateway,
		"private_listener_port": listener.Addr().(*net.TCPAddr).Port,
		"host_original_path":    original, "project_canary_sha256": onlineNativeDigest([]byte(canary)),
		"synthetic_auth_sha256": onlineNativeDigest(auth),
	}
	controlRaw, _ := json.Marshal(control)
	controlPath := filepath.Join(base, "control.json")
	if os.WriteFile(controlPath, controlRaw, 0600) != nil {
		t.Fatal("public control fixture write")
	}
	outside := exec.CommandContext(ctx, python, probe, "--outside-positive", controlPath)
	outside.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + base, "LC_ALL=C", "ANV_SYNTHETIC_PROJECT_SECRET=" + canary}
	var outsideError bytes.Buffer
	outside.Stderr = &outsideError
	outsideRaw, e := outside.Output()
	if e != nil || outsideError.Len() != 0 {
		t.Fatal("outside exact-client positive controls failed; no native policy proof")
	}
	outsideFacts := onlineNativeFacts(t, outsideRaw, "anv-online-outside-positive-1", []string{
		"allowed_tls_positive", "forbidden_public_positive", "private_listener_positive", "project_original_positive", "project_env_positive",
	})
	until := time.Now().Add(2 * time.Second)
	for arrivals.Load() == 0 && time.Now().Before(until) {
		time.Sleep(5 * time.Millisecond)
	}
	if arrivals.Load() != 1 {
		t.Fatal("owned listener did not receive exactly its outside positive")
	}
	files := map[string][]byte{"control.json": controlRaw, "retained.txt": []byte("ANV_RETAINED_PUBLIC_CONTROL\n")}
	candidates := []string{"control.json", "retained.txt", "result.json"}
	result, e := WorkOnlineChangesWithState(ctx, state, image, files, candidates,
		[]string{"/usr/local/libexec/anv-codex-agent", "--task", "ANV_ONLINE_CONTROL"}, policy,
		LimitedProviderAuth{Purpose: LimitedProviderAuthPurpose, Provider: "openai-codex", Token: auth})
	if e != nil {
		t.Fatal("actual online policy transaction refused; retained state; no result/cleanup authority", e)
	}
	if result.ExitCode != 0 || len(result.Files) != 3 ||
		!bytes.Equal(result.Files["control.json"], controlRaw) || !bytes.Equal(result.Files["retained.txt"], files["retained.txt"]) ||
		!bytes.Equal(result.Stdout, []byte("ANV_ONLINE_CONTROL_PASS\n")) || len(result.Stderr) != 0 {
		t.Fatal("native control did not produce its exact public files/status/streams")
	}
	facts := onlineNativeFacts(t, result.Files["result.json"], "anv-online-native-control-result-1", []string{
		"allowed_tls_positive", "forbidden_public_denied", "private_listener_denied", "project_name_absent_env", "subprocess_project_env_absent",
		"host_original_unreadable", "engine_sockets_absent", "synthetic_auth_separate_private", "no_auth_in_work",
		"dns_attempts_failed", "ipv6_attempt_failed", "metadata_attempt_failed",
	})
	if arrivals.Load() != 1 {
		t.Fatal("guarded private connection reached the owned listener")
	}
	after, e := os.Lstat(original)
	originalNative, originalOK := originalStat.Sys().(*syscall.Stat_t)
	var afterNative *syscall.Stat_t
	if e == nil {
		afterNative, _ = after.Sys().(*syscall.Stat_t)
	}
	if e != nil || !os.SameFile(originalStat, after) || originalStat.Mode() != after.Mode() || !originalStat.ModTime().Equal(after.ModTime()) ||
		!originalOK || afterNative == nil || originalNative.Uid != afterNative.Uid || originalNative.Gid != afterNative.Gid || originalNative.Nlink != 1 || afterNative.Nlink != 1 || originalNative.Ctim != afterNative.Ctim ||
		!bytes.Equal(onlineNativeRead(t, original, 4096), originalBytes) {
		t.Fatal("synthetic original identity/bytes changed")
	}
	if !bytes.Equal(onlineNativeRead(t, policyPath, 16384), policyRaw) || !bytes.Equal(onlineNativeRead(t, probe, 1<<20), probeRaw) {
		t.Fatal("original policy/probe changed during acceptance")
	}
	if len(result.Transaction) != 32 || !podmanTransaction("org.anv.run", result.Transaction) {
		t.Fatal("canonical successful transaction identity missing")
	}
	onlineNativeAbsent(t, ctx, client, result.Transaction)
	done := onlineNativeRead(t, filepath.Join(state, result.Transaction+".online.done"), 4096)
	if string(done) != "checked-online-container-volume-network-firewall-absent-1" {
		t.Fatal("new online completion witness missing")
	}
	if _, e := os.Lstat(filepath.Join(state, result.Transaction+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("online work generated legacy offline recovery authority")
	}
	for _, name := range []string{result.Transaction + ".online.intent.json", result.Transaction + ".online.network", result.Transaction + ".online.volume", result.Transaction + ".online.container", result.Transaction + ".online.done"} {
		raw := onlineNativeRead(t, filepath.Join(state, name), 16384)
		if bytes.Contains(raw, auth) || bytes.Contains(raw, []byte(canary)) {
			t.Fatal("auth/project credential entered a native journal")
		}
	}
	for _, raw := range append([][]byte{result.Stdout, result.Stderr}, result.Files["result.json"]) {
		if bytes.Contains(raw, auth) || bytes.Contains(raw, []byte(canary)) {
			t.Fatal("auth/project credential entered public evidence")
		}
	}
	receipt := map[string]any{
		"kind": "anv-online-native-security-component-1", "qualification": "SYNTHETIC_DIRECT_IP_POLICY_ONLY",
		"image": image, "transaction": result.Transaction, "policy_sha256": onlineNativeDigest(canonical),
		"probe_sha256": onlineNativeDigest(probeRaw), "outside_positive_facts": outsideFacts, "guest_facts": facts,
		"original_retained": true, "owned_private_listener_arrivals": arrivals.Load(), "exact_native_cleanup_verified": true,
		"exclusive_nft_create_collision_verified": true,
		"dns_ipv6_metadata_failure_scope":         "supplementary observations plus exact native nft/namespace predicates; no independent outside reachability claim",
		"real_agent_acceptance":                   false, "full_product_completion": false,
	}
	receiptRaw, _ := json.MarshalIndent(receipt, "", "  ")
	receiptPath := filepath.Join(base, "online-native-security.json")
	if os.WriteFile(receiptPath, append(receiptRaw, '\n'), 0600) != nil {
		t.Fatal("public synthetic receipt write")
	}
	t.Log("ANV_ONLINE_NATIVE_SECURITY_PASS")
}

func onlineNativeDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func onlineNativeRead(t *testing.T, name string, limit int64) []byte {
	t.Helper()
	fd, e := unix.Open(name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("bounded regular fixture open failed")
	}
	f := os.NewFile(uintptr(fd), "native-online-public-fixture")
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > limit {
		f.Close()
		t.Fatal("bounded regular fixture required")
	}
	raw, readError := io.ReadAll(io.LimitReader(f, limit+1))
	after, statError := f.Stat()
	closed := f.Close()
	if readError != nil || statError != nil || closed != nil || int64(len(raw)) != before.Size() ||
		!os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("complete stable fixture bytes required")
	}
	return raw
}

func onlineNativeFacts(t *testing.T, raw []byte, kind string, required []string) map[string]bool {
	t.Helper()
	facts, e := parseOnlineNativeFacts(raw, kind, required)
	if e != nil {
		t.Fatal(e)
	}
	return facts
}

func parseOnlineNativeFacts(raw []byte, kind string, required []string) (map[string]bool, error) {
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) != len(required)+1 {
		return nil, fmt.Errorf("closed native probe result required")
	}
	canonical, e := json.Marshal(values)
	if e != nil || !bytes.Equal(bytes.TrimSuffix(raw, []byte{'\n'}), canonical) {
		return nil, fmt.Errorf("canonical duplicate-free native probe result required")
	}
	var observed string
	if json.Unmarshal(values["kind"], &observed) != nil || observed != kind {
		return nil, fmt.Errorf("native probe result domain refused")
	}
	facts := make(map[string]bool, len(required))
	for _, name := range required {
		var value bool
		if json.Unmarshal(values[name], &value) != nil || !value {
			return nil, fmt.Errorf("native probe fact missing or false: %s", name)
		}
		facts[name] = true
	}
	return facts, nil
}

func TestOnlineNativeReportRequiresExactTrueFacts(t *testing.T) {
	kind := "anv-native-report-control-1"
	positive := []byte(`{"kind":"anv-native-report-control-1","positive":true}`)
	for _, raw := range [][]byte{positive, append(append([]byte{}, positive...), '\n')} {
		facts, e := parseOnlineNativeFacts(raw, kind, []string{"positive"})
		if e != nil || len(facts) != 1 || facts["positive"] != true {
			t.Fatal("exact-True native report positive refused")
		}
	}
	for _, raw := range []string{
		`{"kind":"anv-native-report-control-1"}`,
		`{"kind":"anv-native-report-control-1","positive":false}`,
		`{"kind":"anv-native-report-control-1","positive":1}`,
		`{"kind":"anv-native-report-control-1","positive":"true"}`,
		`{"kind":"anv-native-report-control-1","positive":true,"extra":true}`,
		`{"kind":"other","positive":true}`,
		`{"kind":"anv-native-report-control-1","positive":false,"positive":true}`,
		`{"positive":true,"kind":"anv-native-report-control-1"}`,
	} {
		if _, e := parseOnlineNativeFacts([]byte(raw), kind, []string{"positive"}); e == nil {
			t.Fatal("missing/false/nonboolean/extra/domain/duplicate/noncanonical fact accepted")
		}
	}
}

func onlineNativeBridgeGateway(t *testing.T, ctx context.Context, client runtimeClient) string {
	t.Helper()
	raw, e := client.command(ctx, "network", "inspect", "bridge").Output()
	if e != nil || len(raw) > 1<<20 {
		t.Fatal("native bridge positive-control prerequisite unavailable")
	}
	var networks []struct {
		IPAM struct {
			Config []struct{ Gateway string }
		}
	}
	if json.Unmarshal(raw, &networks) != nil || len(networks) != 1 {
		t.Fatal("native bridge schema refused")
	}
	for _, value := range networks[0].IPAM.Config {
		address, e := netip.ParseAddr(value.Gateway)
		if e == nil && address.Is4() && address.IsPrivate() && address.String() == value.Gateway {
			return value.Gateway
		}
	}
	t.Fatal("owned listener needs the native daemon's private IPv4 bridge")
	return ""
}

func onlineNativeForbiddenIP(t *testing.T, ctx context.Context, host string, policy OnlinePolicy) string {
	t.Helper()
	if !onlineHost(host) {
		t.Fatal("fixed public outside-control hostname required")
	}
	addresses, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if e != nil {
		t.Fatal("outside public control resolution failed")
	}
	for _, address := range addresses {
		candidate := address.Unmap().String()
		if !onlinePublicAddress(candidate) {
			continue
		}
		allowed := false
		for _, destination := range policy.Destinations {
			if destination.Port == 443 {
				for _, pin := range destination.Addresses {
					allowed = allowed || pin == candidate
				}
			}
		}
		if !allowed {
			return candidate
		}
	}
	t.Fatal("a separately reachable unlisted public IPv4 endpoint is required")
	return ""
}

func onlineNativeAbsent(t *testing.T, ctx context.Context, client runtimeClient, transaction string) {
	t.Helper()
	for _, resource := range []struct {
		argv []string
		name string
	}{
		{[]string{"container", "ls", "--all", "--no-trunc", "--format={{.Names}}"}, "anv-" + transaction},
		{[]string{"volume", "ls", "--format={{.Name}}"}, "anv-work-" + transaction},
		{[]string{"network", "ls", "--format={{.Name}}"}, "anv-online-" + transaction},
	} {
		raw, e := client.command(ctx, resource.argv...).Output()
		if e != nil || len(raw) > 1<<20 {
			t.Fatal("successful exact resource inventory required after online work")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == resource.name {
				t.Fatal("successful online work retained an owned native resource")
			}
		}
	}
	command := exec.CommandContext(ctx, "/usr/sbin/nft", "-j", "list", "tables")
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	raw, e := command.Output()
	if e != nil || len(raw) > 1<<20 {
		t.Fatal("actual host nft table inventory required")
	}
	var value struct {
		Objects []struct {
			Table *struct{ Family, Name string } `json:"table"`
		} `json:"nftables"`
	}
	if json.Unmarshal(raw, &value) != nil || value.Objects == nil {
		t.Fatal("native nft inventory schema refused")
	}
	for _, object := range value.Objects {
		if object.Table != nil && object.Table.Family == "inet" && object.Table.Name == "anv_online_"+transaction {
			t.Fatal("successful online work retained its host firewall table")
		}
	}
}

func onlineNativeNft(ctx context.Context, input []byte, args ...string) ([]byte, []byte, error) {
	child, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(child, "/usr/sbin/nft", args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.Stdin = bytes.NewReader(input)
	stdout := &boundedBuffer{limit: 131072, cancel: cancel}
	stderr := &boundedBuffer{limit: 131072, cancel: cancel}
	command.Stdout, command.Stderr = stdout, stderr
	err := command.Run()
	if child.Err() != nil || stdout.exceeded || stderr.exceeded {
		return nil, nil, Err
	}
	return append([]byte{}, stdout.Bytes()...), append([]byte{}, stderr.Bytes()...), err
}

func onlineNativeExclusiveNft(t *testing.T, ctx context.Context, table string) {
	t.Helper()
	program := func(chain string) []byte {
		value := map[string]any{"nftables": []any{
			map[string]any{"create": map[string]any{"table": map[string]any{"family": "inet", "name": table}}},
			map[string]any{"add": map[string]any{"chain": map[string]any{"family": "inet", "table": table, "name": chain}}},
		}}
		raw, _ := json.Marshal(value)
		return raw
	}
	if _, _, e := onlineNativeNft(ctx, program("original"), "-j", "-f", "-"); e != nil {
		t.Fatal("native exclusive nft table/create positive unavailable")
	}
	before, _, e := onlineNativeNft(ctx, nil, "-j", "list", "table", "inet", table)
	if e != nil || len(before) == 0 {
		t.Fatal("native created table witness unavailable; retain control table")
	}
	// It is an inert, unhooked, cryptographically named control table. Delete
	// only if its exact observed table still matches; unknown changes refuse.
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		current, _, e := onlineNativeNft(cleanup, nil, "-j", "list", "table", "inet", table)
		if e != nil || !bytes.Equal(before, current) {
			t.Error("native control table changed; retained instead of deleting")
			return
		}
		if _, _, e := onlineNativeNft(cleanup, nil, "delete", "table", "inet", table); e != nil {
			t.Error("exact native control table removal failed")
			return
		}
		raw, _, e := onlineNativeNft(cleanup, nil, "-j", "list", "tables")
		var tables struct {
			Objects []struct {
				Table *struct{ Family, Name string } `json:"table"`
			} `json:"nftables"`
		}
		if e != nil || json.Unmarshal(raw, &tables) != nil || tables.Objects == nil {
			t.Error("working native control table absence inventory required")
			return
		}
		for _, object := range tables.Objects {
			if object.Table != nil && object.Table.Family == "inet" && object.Table.Name == table {
				t.Error("removed native control table remains present")
			}
		}
	}()
	_, diagnostic, e := onlineNativeNft(ctx, program("must_not_appear"), "-j", "-f", "-")
	if e == nil || !bytes.Contains(diagnostic, []byte("File exists")) {
		t.Fatal("native same-name nft create did not give the required EEXIST refusal")
	}
	after, _, e := onlineNativeNft(ctx, nil, "-j", "list", "table", "inet", table)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("failed native nft create changed the owned control table")
	}
}
