//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/ownerterminal"
	"golang.org/x/sys/unix"
)

type codexBootstrapStatus struct {
	Kind            string         `json:"kind"`
	Started         bool           `json:"official_process_started"`
	Waited          bool           `json:"child_waited"`
	ExitCode        int            `json:"exit_code"`
	ExitMethod      string         `json:"exit_method"`
	RawMode         bool           `json:"raw_mode_observed"`
	Output          bool           `json:"output_observed"`
	OutputBytes     int            `json:"output_bytes"`
	OutputSHA       string         `json:"output_sha256"`
	InputBytes      int            `json:"input_bytes"`
	InputReceived   int            `json:"input_received_bytes"`
	TerminalEOF     bool           `json:"terminal_eof"`
	OutputLimit     bool           `json:"output_limit_hit"`
	LocalProfile    string         `json:"guest_local_query_profile"`
	LocalRefused    bool           `json:"guest_local_adapter_refused"`
	LocalRefusal    string         `json:"guest_local_refusal"`
	LocalPrevious   string         `json:"guest_local_previous_token"`
	LocalQueries    map[string]int `json:"guest_local_queries"`
	LocalReplyBytes int            `json:"guest_local_reply_bytes"`
	AuthCreated     bool           `json:"auth_file_created"`
	ProviderAuth    bool           `json:"provider_auth_supplied"`
	ModelPrompt     bool           `json:"model_prompt_supplied"`
	FullProduct     bool           `json:"full_product_completion"`
}

type codexBootstrapProof struct {
	Kind             string               `json:"kind"`
	Image            string               `json:"image"`
	Transaction      string               `json:"transaction"`
	RetainedExact    bool                 `json:"retained_public_file_exact"`
	TerminalRestored bool                 `json:"owner_terminal_restored"`
	GuardCleanup     bool                 `json:"guard_cleanup_verified"`
	StatusUnverified bool                 `json:"guarded_guest_status_unverified"`
	Status           codexBootstrapStatus `json:"bootstrap"`
}

func bootstrapQueries(raw []byte) map[string]int {
	result := map[string]int{}
	for _, entry := range []struct {
		name  string
		value []byte
	}{
		{"cursor-position-dsr", []byte("\x1b[6n")}, {"status-dsr", []byte("\x1b[5n")},
		{"primary-device-attributes", []byte("\x1b[c")}, {"primary-device-attributes-zero", []byte("\x1b[0c")},
		{"secondary-device-attributes", []byte("\x1b[>c")}, {"secondary-device-attributes-zero", []byte("\x1b[>0c")},
		{"keyboard-protocol-query", []byte("\x1b[?u")}, {"window-title-query", []byte("\x1b[20t")},
		{"window-label-query", []byte("\x1b[21t")}, {"osc-clipboard", []byte("\x1b]52;")},
		{"foreground-color-query", []byte("\x1b]10;?")}, {"background-color-query", []byte("\x1b]11;?")},
		{"cursor-color-query", []byte("\x1b]12;?")}, {"color-scheme-query", []byte("\x1b[?996n")},
		{"terminal-version-query", []byte("\x1b[>q")}, {"terminal-version-query-zero", []byte("\x1b[>0q")},
		{"window-pixels-query", []byte("\x1b[14t")}, {"window-cells-query", []byte("\x1b[18t")},
		{"dcs-capability-query", []byte("\x1bP+q")}, {"dcs-setting-query", []byte("\x1bP$q")},
		{"focus-events-enable", []byte("\x1b[?1004h")}, {"alternate-screen-enable", []byte("\x1b[?1049h")},
		{"mouse-basic-enable", []byte("\x1b[?1000h")}, {"mouse-sgr-enable", []byte("\x1b[?1006h")},
		// Exact fixed-token observations from the already private SDK capture.
		// These never revise the first-refusal class when a frame was truncated.
		{"kitty-push-disambiguate", []byte("\x1b[>1u")}, {"kitty-push-events", []byte("\x1b[>3u")},
		{"kitty-push-all-keys", []byte("\x1b[>15u")}, {"kitty-push-associated-text", []byte("\x1b[>31u")},
		{"kitty-pop-default", []byte("\x1b[<u")}, {"kitty-pop-one", []byte("\x1b[<1u")},
		{"kitty-set-zero-reset", []byte("\x1b[=0u")},
		{"modify-other-keys-zero-reset", []byte("\x1b[>4;0m")},
		{"alternate-scroll-mode-query", []byte("\x1b[?1007$p")},
		{"bidi-mode-query", []byte("\x1b[8$p")},
		{"application-cursor-enable", []byte("\x1b[?1h")}, {"application-cursor-disable", []byte("\x1b[?1l")},
		{"autowrap-enable", []byte("\x1b[?7h")}, {"autowrap-disable", []byte("\x1b[?7l")},
		{"cursor-blink-enable", []byte("\x1b[?12h")}, {"cursor-blink-disable", []byte("\x1b[?12l")},
		{"graphics-charset-g0", []byte("\x1b(0")}, {"graphics-charset-g1", []byte("\x1b)0")},
		{"application-keypad-enable", []byte("\x1b=")}, {"application-keypad-disable", []byte("\x1b>")},
		{"osc-envelope", []byte("\x1b]")}, {"dcs-envelope", []byte("\x1bP")},
	} {
		result[entry.name] = bytes.Count(raw, entry.value)
	}
	return result
}

func bootstrapTransaction(t *testing.T, state string) string {
	t.Helper()
	entries, e := os.ReadDir(state)
	if e != nil {
		t.Fatal("private runtime enumeration refused")
	}
	transaction := ""
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".intent.json") {
			continue
		}
		value := strings.TrimSuffix(entry.Name(), ".intent.json")
		if transaction != "" || !podmanTransaction("org.anv.run", value) {
			t.Fatal("exact single offline transaction required")
		}
		transaction = value
	}
	if transaction == "" {
		t.Fatal("offline transaction not observed")
	}
	return transaction
}

func TestCodexTUIOfflineNative(t *testing.T) {
	child := os.Getenv("ANV_TEST_OWNED_GUARD_PTY_CHILD") == "codex-empty-auth-ui"
	if !child && os.Getenv("ANV_REQUIRE_CODEX_TUI_NATIVE") != "1" {
		t.Skip("explicit root network-none empty-auth Codex UI control required")
	}
	image := os.Getenv("ANV_TEST_ONLINE_IMAGE")
	if os.Getuid() != 0 || os.Geteuid() != 0 || !imageID.MatchString(image) {
		t.Fatal("explicit native root and immutable Codex image required")
	}
	if child {
		codexTUIOfflineChild(t, image)
		return
	}
	public := os.Getenv("ANV_TEST_CODEX_TUI_PUBLIC_DIR")
	if !filepath.IsAbs(public) {
		t.Fatal("explicit public metadata directory required")
	}
	if info, e := os.Lstat(public); e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("existing real public metadata directory required")
	}
	base, e := os.MkdirTemp("/var/lib", "anv-codex-ui-native-")
	if e != nil {
		t.Fatal("new private native UI fixture required")
	}
	t.Log("retained_native_codex_ui_fixture=" + base)
	metadata := map[string]any{"kind": "anv-codex-ui-bootstrap-native-1", "classification": "NATIVE_UI_COLLECTOR_REFUSED_OR_INCOMPLETE",
		"image": image, "network_none_observed": false, "guard_cleanup_verified": false, "production_filter_accepted": false,
		"provider_auth_supplied": false, "model_prompt_supplied": false, "real_model_qualified": false, "full_product_completion": false,
		"raw_transcript_private": true, "transcript_observed": false}
	defer func() {
		// The shared controller persists raw bytes before this outer defer. Only
		// closed byte-pattern counts/digests leave that private retained directory.
		if raw, e := os.ReadFile(filepath.Join(base, "tty-transcript.bin")); e == nil && len(raw) <= 16<<20 {
			h := sha256.Sum256(raw)
			metadata["transcript_observed"] = true
			metadata["transcript_bytes"] = len(raw)
			metadata["transcript_sha256"] = hex.EncodeToString(h[:])
			metadata["observed_query_patterns"] = bootstrapQueries(raw)
		}
		if raw, e := os.ReadFile(filepath.Join(base, "sdk-transcript.bin")); e == nil && len(raw) <= 1<<20 {
			metadata["sdk_query_patterns"] = bootstrapQueries(raw)
		}
		raw, e := json.MarshalIndent(metadata, "", "  ")
		if e != nil {
			t.Error("closed UI metadata encoding")
			return
		}
		path := filepath.Join(public, "public-codex-tui-bootstrap.json")
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			t.Error("fresh closed UI receipt required")
			return
		}
		raw = append(raw, '\n')
		n, we := f.Write(raw)
		se := f.Sync()
		ce := f.Close()
		if we != nil || se != nil || ce != nil || n != len(raw) {
			t.Error("closed UI receipt publication refused")
		}
	}()
	networkNone := false
	observedTX := ""
	filter := ownerterminal.NewOutputFilter()
	observed := runOwnedGuardPTYControl(t, ownedGuardPTYControl{
		TestName: "TestCodexTUIOfflineNative", ChildMode: "codex-empty-auth-ui", Image: image, Base: base,
		Ready: "ANV_CODEX_TUI_BOOTSTRAP_READY", Pass: "ANV_CODEX_TUI_BOOTSTRAP_DONE", Input: []byte{3},
		Filter: filter.Feed, FilterFinish: filter.Finish, FilterDiagnostic: true,
		OnReady: func() {
			state := filepath.Join(base, "runtime")
			observedTX = bootstrapTransaction(t, state)
			cid := string(onlineNativeRead(t, filepath.Join(state, observedTX+".container"), 128))
			if !regexpContainerID(cid) {
				t.Fatal("exact observed container identity required")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client := newDockerClient(t.TempDir())
			raw, e := dockerOutput(ctx, client, "inspect", "--type=container", cid)
			var values []struct {
				ID, Name, Image string
				HostConfig      struct{ NetworkMode string }
			}
			if e != nil || json.Unmarshal(raw, &values) != nil || len(values) != 1 || values[0].ID != cid || values[0].Name != "/anv-"+observedTX || values[0].Image != image || values[0].HostConfig.NetworkMode != "none" {
				t.Fatal("actual current guarded network-none container required")
			}
			networkNone = true
			metadata["network_none_observed"] = true
		},
	})
	var proof codexBootstrapProof
	if json.Unmarshal(observed.Proof, &proof) != nil {
		t.Fatal("bounded private UI proof parse refused")
	}
	encoded, _ := json.Marshal(proof)
	if !bytes.Equal(observed.Proof, append(encoded, '\n')) || proof.Kind != "anv-offline-codex-ui-proof-1" || proof.Image != image || proof.Transaction != observedTX || !proof.RetainedExact || !proof.TerminalRestored || !proof.GuardCleanup || !proof.StatusUnverified || !networkNone {
		t.Fatal("closed actual offline UI/cleanup proof required")
	}
	s := proof.Status
	metadata["guard_cleanup_verified"] = true
	metadata["owner_terminal_restored"] = true
	metadata["production_filter_accepted"] = !observed.FilterRefused && !observed.FilterFinishErr
	metadata["production_filter_refusal_class"] = filter.RefusalClass()
	metadata["official_ui_process_started"] = s.Started
	metadata["sdk_raw_mode_observed"] = s.RawMode
	metadata["sdk_output_observed"] = s.Output
	metadata["sdk_exit_code"] = s.ExitCode
	metadata["sdk_exit_method"] = s.ExitMethod
	metadata["sdk_terminal_eof"] = s.TerminalEOF
	metadata["sdk_child_waited"] = s.Waited
	metadata["sdk_output_sha256"] = s.OutputSHA
	metadata["sdk_output_bytes"] = s.OutputBytes
	metadata["exit_control_forwarded_bytes"] = s.InputBytes
	metadata["auth_file_created"] = s.AuthCreated
	metadata["guest_local_query_profile"] = s.LocalProfile
	metadata["guest_local_adapter_refused"] = s.LocalRefused
	metadata["guest_local_refusal"] = s.LocalRefusal
	metadata["guest_local_previous_token"] = s.LocalPrevious
	metadata["guest_local_queries"] = s.LocalQueries
	metadata["guest_local_reply_bytes"] = s.LocalReplyBytes
	compatible := s.Kind == "anv-codex-empty-auth-ui-bootstrap-1" && s.Started && s.Waited && s.RawMode && s.Output && s.TerminalEOF &&
		s.InputBytes == 1 && s.InputReceived == 1 && s.ExitMethod == "owner-control" && (s.ExitCode == 0 || s.ExitCode == 130 || s.ExitCode == -2) &&
		!s.OutputLimit && !s.AuthCreated && !s.ProviderAuth && !s.ModelPrompt && !s.FullProduct &&
		s.LocalProfile == "anv-codex-legacy-local-1" && !s.LocalRefused && !observed.FilterRefused && !observed.FilterFinishErr
	if !compatible {
		metadata["classification"] = "ACTUAL_OFFLINE_CODEX_UI_STARTUP_OR_FILTER_REFUSED"
		t.Error("actual empty-auth Codex UI compatibility refused; closed metadata and private transcript retained")
		return
	}
	metadata["classification"] = "ACTUAL_OFFLINE_CODEX_UI_START_STOP_COMPONENT_ONLY"
	t.Log("ANV_OFFLINE_CODEX_UI_BOOTSTRAP_PASS")
}

func codexTUIOfflineChild(t *testing.T, image string) {
	t.Helper()
	proofFile := ownedGuardPTYProof(t)
	defer func() {
		if proofFile.Close() != nil {
			t.Error("private UI proof close")
		}
	}()
	base := os.Getenv("ANV_TEST_OWNED_GUARD_PTY_BASE")
	if !filepath.IsAbs(base) {
		t.Fatal("fresh private UI base required")
	}
	state := filepath.Join(base, "runtime")
	if InitRuntimeState(state) != nil {
		t.Fatal("fresh offline UI runtime required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	before, e := unix.IoctlGetTermios(0, unix.TCGETS)
	if e != nil {
		t.Fatal("owned UI terminal snapshot")
	}
	retained := []byte("ANV fixed public empty-auth UI fixture; no model prompt or project credentials\n")
	files := map[string][]byte{"retained.txt": retained, "tui-bootstrap-result.json": []byte("{}\n"), "tui-bootstrap-sdk.bin": {}}
	r, e := WorkChangesPTYWithState(ctx, state, image, files, []string{"retained.txt", "tui-bootstrap-result.json", "tui-bootstrap-sdk.bin"}, []string{"/usr/local/libexec/anv-codex-tui-bootstrap"}, os.Stdin, os.Stdout, os.Stderr)
	if e != nil {
		t.Fatal("actual offline guarded UI collector refused; private state retained", e)
	}
	after, e := unix.IoctlGetTermios(0, unix.TCGETS)
	if e != nil || !reflect.DeepEqual(before, after) || r.GuestExitStatus != nil || len(r.Files) != 3 || !bytes.Equal(r.Files["retained.txt"], retained) || ctx.Err() != nil {
		t.Fatal("offline UI terminal/public result shape refused")
	}
	var status codexBootstrapStatus
	raw := r.Files["tui-bootstrap-result.json"]
	if len(raw) > 8192 || json.Unmarshal(raw, &status) != nil {
		t.Fatal("closed UI collector facts missing")
	}
	encoded, _ := json.Marshal(status)
	if !bytes.Equal(raw, append(encoded, '\n')) || status.Kind != "anv-codex-empty-auth-ui-bootstrap-1" || !status.Started || !status.Waited || status.OutputBytes < 0 || status.OutputBytes > 1<<20 || !canonicalBootstrapSHA(status.OutputSHA) || status.InputBytes < 0 || status.InputBytes > 8 || status.InputReceived < 0 || status.InputReceived > 8 || status.ExitCode < -64 || status.ExitCode > 255 || status.ProviderAuth || status.ModelPrompt || status.FullProduct {
		t.Fatal("exact no-auth UI collector schema required")
	}
	validExit := map[string]bool{"natural": true, "owner-control": true, "term-signal": true, "kill-signal": true, "output-bound": true}
	if !validExit[status.ExitMethod] {
		t.Fatal("closed UI exit class required")
	}
	if !validBootstrapLocalQueries(status) {
		t.Fatal("closed guest-local query facts required")
	}
	sdkRaw := r.Files["tui-bootstrap-sdk.bin"]
	sdkSHA := sha256.Sum256(sdkRaw)
	if len(sdkRaw) != status.OutputBytes || hex.EncodeToString(sdkSHA[:]) != status.OutputSHA {
		t.Fatal("private SDK capture digest/count binding required")
	}
	// Raw SDK bytes are kept ONLY in the already private native base. Neither
	// the proof pipe nor public metadata includes their contents.
	f, e := os.OpenFile(filepath.Join(base, "sdk-transcript.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("fresh private SDK transcript required")
	}
	n, we := f.Write(sdkRaw)
	se, ce := f.Sync(), f.Close()
	if we != nil || se != nil || ce != nil || n != len(sdkRaw) {
		t.Fatal("private SDK transcript persistence refused")
	}
	tx := bootstrapTransaction(t, state)
	j, e := loadWorkJournal(state, tx)
	if e != nil {
		t.Fatal("current closed offline journal required")
	}
	defer j.close()
	client := newDockerClient(t.TempDir())
	done, e := j.read(".done")
	if e != nil || string(done) != "observed-absent-v1" || j.intent.Image != image || !journalAbsent(ctx, client, j) {
		t.Fatal("exact current offline UI cleanup required")
	}
	proof := codexBootstrapProof{"anv-offline-codex-ui-proof-1", image, tx, true, true, true, true, status}
	encoded, _ = json.Marshal(proof)
	encoded = append(encoded, '\n')
	if n, e := proofFile.Write(encoded); e != nil || n != len(encoded) {
		t.Fatal("private bounded UI proof publication")
	}
	fmt.Fprintln(os.Stderr, "ANV_NATIVE_OFFLINE_UI_CHILD_COMPLETE")
}

func canonicalBootstrapSHA(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, e := hex.DecodeString(value)
	return e == nil
}

func validBootstrapLocalQueries(s codexBootstrapStatus) bool {
	if s.LocalProfile != "anv-codex-legacy-local-1" || s.LocalQueries == nil || s.LocalReplyBytes < 0 || s.LocalReplyBytes > 4096 {
		return false
	}
	reasons := map[string]bool{"none": true, "query-count-bound": true, "multiple-cursor-query": true,
		"osc-terminator": true, "unknown-osc": true, "stream-state": true, "input-bound": true,
		"escape-bound": true, "csi-byte": true, "osc-escape": true, "osc-byte": true, "control-string": true,
		"control-byte": true, "reply-bound": true, "invalid-utf8": true, "incomplete-output": true,
		"unsupported-keyboard-set": true, "unsupported-keyboard-push": true,
		"unsupported-keyboard-pop": true, "unsupported-keyboard-other": true,
		"unsupported-terminal-mode-query": true, "unsupported-terminal-mode-toggle": true}
	previous := map[string]bool{"stream-start": true, "cursor-rebaseline": true, "startup-query": true,
		"focus-mode": true, "keyboard-cleanup": true, "keyboard-reset": true, "csi-output": true, "esc-output": true, "text": true, "control-whitespace": true}
	if !reasons[s.LocalRefusal] || !previous[s.LocalPrevious] || s.LocalRefused != (s.LocalRefusal != "none") {
		return false
	}
	allowed := map[string]bool{"cursor-position-dsr": true, "keyboard-protocol-query": true,
		"primary-device-attributes": true, "focus-events-local-only": true,
		"foreground-color-query": true, "background-color-query": true, "keyboard-cleanup-local-only": true,
		"keyboard-zero-reset-local-only": true, "modify-other-keys-reset-local-only": true,
		"alternate-scroll-mode-query": true, "bidi-mode-query-unsupported": true}
	total := 0
	for name, n := range s.LocalQueries {
		if !allowed[name] || n < 1 || n > 16 {
			return false
		}
		total += n
	}
	return total <= 64
}

func TestBootstrapLocalQueryFactsAreClosed(t *testing.T) {
	s := codexBootstrapStatus{LocalProfile: "anv-codex-legacy-local-1", LocalQueries: map[string]int{"cursor-position-dsr": 1, "keyboard-zero-reset-local-only": 1, "keyboard-cleanup-local-only": 2, "alternate-scroll-mode-query": 1, "bidi-mode-query-unsupported": 1}, LocalReplyBytes: 6, LocalRefusal: "none", LocalPrevious: "keyboard-reset"}
	if !validBootstrapLocalQueries(s) {
		t.Fatal("fixed guest-local facts refused")
	}
	for _, key := range []string{"PRIVATE_PAYLOAD", "\x1b]52;c;?"} {
		s.LocalQueries = map[string]int{key: 1}
		if validBootstrapLocalQueries(s) {
			t.Fatal("unknown query metadata accepted")
		}
	}
	s.LocalQueries = map[string]int{}
	s.LocalRefusal = "PRIVATE_PAYLOAD"
	if validBootstrapLocalQueries(s) {
		t.Fatal("raw refusal class accepted")
	}
	s.LocalRefusal = "none"
	s.LocalPrevious = "PRIVATE_PAYLOAD"
	if validBootstrapLocalQueries(s) {
		t.Fatal("raw previous-token class accepted")
	}
}

func TestBootstrapUnknownModeTogglesStillHitStrictOwnerFilter(t *testing.T) {
	// The guest adapter recognizes only its two exact queries. Unknown query
	// and toggle spelling remains forbidden by the actual display filter too,
	// including prefixes combined with an otherwise permitted cursor mode.
	for _, token := range []string{"\x1b[?1007h", "\x1b[?1007l", "\x1b[?01007h", "\x1b[?01007l",
		"\x1b[?1007;25h", "\x1b[?25;1007l", "\x1b[8h", "\x1b[8l", "\x1b[08h", "\x1b[08l", "\x1b[8;1h",
		"\x1b[?01007$p", "\x1b[?1007;25$p", "\x1b[08$p", "\x1b[8;1007$p"} {
		filter := ownerterminal.NewOutputFilter()
		if out, e := filter.Feed([]byte(token)); e == nil || len(out) != 0 || filter.Finish() == nil {
			t.Fatal("unsupported mode spelling reached owner display")
		}
	}
}

func TestBootstrapQueryClassificationNeverCopiesPayload(t *testing.T) {
	value := bootstrapQueries([]byte("\x1b[6n\x1b[?u\x1b]52;c;PRIVATE_PAYLOAD\a\x1b[>1u\x1b[<1u\x1b[?7l\x1b[=0u\x1b[=00u\x1b[>4;0m\x1b[>4;00m\x1b[8$p\x1b[?1007$p\x1b[?01007$p\x1b[>987654uPRIVATE_BODY"))
	if value["cursor-position-dsr"] != 1 || value["keyboard-protocol-query"] != 1 || value["osc-clipboard"] != 1 {
		t.Fatal("closed query classification")
	}
	if value["kitty-push-disambiguate"] != 1 || value["kitty-pop-one"] != 1 || value["autowrap-disable"] != 1 || value["kitty-set-zero-reset"] != 1 || value["modify-other-keys-zero-reset"] != 1 {
		t.Fatal("exact fixed-mode observations missing")
	}
	if value["alternate-scroll-mode-query"] != 1 || value["bidi-mode-query"] != 1 {
		t.Fatal("exact startup mode observations missing")
	}
	raw, _ := json.Marshal(value)
	if bytes.Contains(raw, []byte("PRIVATE_PAYLOAD")) || bytes.Contains(raw, []byte("PRIVATE_BODY")) || bytes.Contains(raw, []byte("987654")) || bytes.Contains(raw, []byte{0x1b}) {
		t.Fatal("raw controls or payload escaped classification")
	}
}
