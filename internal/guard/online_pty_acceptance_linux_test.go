//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

// Shared test-only controller. This is not a runtime entrypoint or backend
// admission seam. Only the already compiled guard.test and fixed test name run.
type ownedGuardPTYControl struct {
	TestName, ChildMode, Image, PolicyPath, Base string
	Ready, Pass                                  string
	Input                                        []byte
	Resize                                       bool
	Filter                                       func([]byte) ([]byte, error)
	FilterFinish                                 func() error
	// Only source-free diagnostic TUI controls may keep capturing privately
	// after refusal; this never changes production display or result policy.
	FilterDiagnostic bool
	// Test-only read-only observations may bracket the fixed input release.
	OnReady func()
}
type ownedGuardPTYObservation struct {
	Transcript, Proof              []byte
	FilterRefused, FilterFinishErr bool
}

func ownedGuardPTYProof(t *testing.T) *os.File {
	t.Helper()
	unix.CloseOnExec(3)
	var info unix.Stat_t
	flags, e := unix.FcntlInt(3, unix.F_GETFL, 0)
	if e != nil || flags&unix.O_ACCMODE != unix.O_WRONLY || unix.Fstat(3, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatal("owned private proof pipe required")
	}
	fdflags, e := unix.FcntlInt(3, unix.F_GETFD, 0)
	if e != nil || fdflags&unix.FD_CLOEXEC == 0 {
		t.Fatal("proof must not enter backend children")
	}
	sid, e := unix.Getsid(0)
	ts, te := unix.IoctlGetInt(0, unix.TIOCGSID)
	pg, pe := unix.IoctlGetInt(0, unix.TIOCGPGRP)
	if e != nil || te != nil || pe != nil || sid != os.Getpid() || ts != sid || pg != unix.Getpgrp() {
		t.Fatal("fresh owned controlling session required")
	}
	return os.NewFile(3, "anv-native-private-pty-proof")
}

func ownedGuardPTYPair(t *testing.T) (int, *os.File) {
	t.Helper()
	fd, e := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("fresh PTY master required")
	}
	if unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0) != nil {
		unix.Close(fd)
		t.Fatal("fresh PTY unlock")
	}
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		unix.Close(fd)
		t.Fatal("exact fresh PTY peer required")
	}
	if unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}) != nil {
		unix.Close(fd)
		unix.Close(int(peer))
		t.Fatal("owned initial geometry")
	}
	return fd, os.NewFile(peer, "anv-native-owned-pty-slave")
}

func runOwnedGuardPTYControl(t *testing.T, opts ownedGuardPTYControl) ownedGuardPTYObservation {
	t.Helper()
	if !regexp.MustCompile(`^Test[A-Za-z0-9]+$`).MatchString(opts.TestName) || opts.ChildMode == "" || len(opts.ChildMode) > 32 || !imageID.MatchString(opts.Image) || !filepath.IsAbs(opts.Base) || len(opts.Ready) == 0 || len(opts.Pass) == 0 || len(opts.Input) > 4096 {
		t.Fatal("closed native PTY controller inputs")
	}
	master, slave := ownedGuardPTYPair(t)
	defer func() {
		if unix.Close(master) != nil {
			t.Error("owned master closure")
		}
	}()
	proofRead, proofWrite, e := os.Pipe()
	if e != nil {
		slave.Close()
		t.Fatal("private proof channel")
	}
	var proofCloseOnce sync.Once
	var proofCloseError error
	closeProof := func() error {
		proofCloseOnce.Do(func() { proofCloseError = proofRead.Close() })
		return proofCloseError
	}
	defer func() {
		if closeProof() != nil {
			t.Error("owned private proof reader closure")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	command := exec.Command(os.Args[0], "-test.run=^"+opts.TestName+"$", "-test.count=1", "-test.v")
	command.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + opts.Base, "LC_ALL=C", "GORACE=atexit_sleep_ms=0", "ANV_REQUIRE_ONLINE_NATIVE=1", "ANV_TEST_ONLINE_IMAGE=" + opts.Image, "ANV_TEST_ONLINE_POLICY=" + opts.PolicyPath, "ANV_TEST_OWNED_GUARD_PTY_CHILD=" + opts.ChildMode, "ANV_TEST_OWNED_GUARD_PTY_BASE=" + opts.Base}
	command.Stdin, command.Stdout, command.Stderr = slave, slave, slave
	command.ExtraFiles = []*os.File{proofWrite}
	pidfd := -1
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0, PidFD: &pidfd}
	if e = command.Start(); e != nil {
		slave.Close()
		proofWrite.Close()
		t.Fatal("owned native test child start")
	}
	waited := make(chan error, 1)
	go func() { waited <- command.Wait() }()
	joined := false
	defer func() {
		if !joined {
			if pidfd >= 0 {
				_ = unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0)
			}
			timer := time.NewTimer(60 * time.Second)
			select {
			case <-waited:
			case <-timer.C:
				if pidfd >= 0 {
					_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
				}
				<-waited
			}
			timer.Stop()
		}
		if pidfd >= 0 && unix.Close(pidfd) != nil {
			t.Error("owned test child pidfd closure")
		}
	}()
	if pidfd < 0 {
		slave.Close()
		proofWrite.Close()
		t.Fatal("native atomic child pidfd required")
	}
	sc, pc := slave.Close(), proofWrite.Close()
	if sc != nil || pc != nil {
		t.Fatal("parent slave/proof-writer closure")
	}
	type proofResult struct {
		raw []byte
		err error
	}
	proofDone := make(chan proofResult, 1)
	go func() {
		raw, e := io.ReadAll(io.LimitReader(proofRead, 32769))
		if e == nil && len(raw) > 32768 {
			e = Err
		}
		proofDone <- proofResult{raw, e}
	}()
	proofJoined := false
	defer func() {
		if !proofJoined {
			closeProof()
			<-proofDone
		}
	}()
	transcript := make([]byte, 0, 4096)
	sent := false
	terminalEOF := false
	defer func() {
		if e := os.WriteFile(filepath.Join(opts.Base, "tty-transcript.bin"), transcript, 0600); e != nil {
			t.Error("private bounded transcript persistence")
		}
	}()
	filterRefused, filterFinishErr := false, false
	var buffer [16384]byte
	for !terminalEOF {
		if ctx.Err() != nil {
			t.Fatal("native PTY controller deadline; retained resources")
		}
		poll := []unix.PollFd{{Fd: int32(master), Events: unix.POLLIN}}
		n, pe := unix.Poll(poll, 50)
		if pe == unix.EINTR {
			continue
		}
		if pe != nil {
			t.Fatal("owned native PTY poll")
		}
		if n == 0 {
			continue
		}
		count, re := unix.Read(master, buffer[:])
		if re == unix.EAGAIN || re == unix.EINTR {
			continue
		}
		if re == unix.EIO {
			terminalEOF = true
			break
		}
		if re != nil || count < 0 {
			t.Fatal("owned native PTY read")
		}
		if count == 0 {
			terminalEOF = true
			break
		}
		if count > (16<<20)-len(transcript) {
			t.Fatal("native PTY transcript bound")
		}
		transcript = append(transcript, buffer[:count]...)
		if opts.Filter != nil && !filterRefused {
			if _, e := opts.Filter(buffer[:count]); e != nil {
				filterRefused = true
				if !opts.FilterDiagnostic {
					t.Fatal("production terminal output profile refused; raw transcript retained privately")
				}
			}
		}
		if !sent && ownedGuardPTYMarker(transcript, opts.Ready) {
			if opts.OnReady != nil {
				opts.OnReady()
			}
			if opts.Resize && unix.IoctlSetWinsize(master, unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 100}) != nil {
				t.Fatal("owned resize control")
			}
			data := opts.Input
			for len(data) > 0 {
				if ctx.Err() != nil {
					t.Fatal("native PTY input deadline")
				}
				n, e := unix.Write(master, data)
				if e == unix.EAGAIN || e == unix.EINTR {
					poll := []unix.PollFd{{Fd: int32(master), Events: unix.POLLOUT}}
					unix.Poll(poll, 50)
					continue
				}
				if e != nil || n <= 0 {
					t.Fatal("native PTY fixed input write")
				}
				data = data[n:]
			}
			sent = true
		}
	}
	var waitError error
	select {
	case waitError = <-waited:
		joined = true
	case <-ctx.Done():
		t.Fatal("native PTY child wait deadline")
	}
	var proof proofResult
	select {
	case proof = <-proofDone:
		proofJoined = true
	case <-ctx.Done():
		t.Fatal("native private proof EOF deadline")
	}
	if opts.FilterFinish != nil && opts.FilterFinish() != nil {
		filterFinishErr = true
		if !opts.FilterDiagnostic {
			t.Fatal("production terminal output profile incomplete")
		}
	}
	if waitError != nil || proof.err != nil || len(proof.raw) == 0 || !terminalEOF || !sent || !ownedGuardPTYMarker(transcript, opts.Pass) || ctx.Err() != nil {
		t.Fatal("native PTY child/protected proof/marker/EOF failed; retained resources")
	}
	return ownedGuardPTYObservation{Transcript: transcript, Proof: proof.raw, FilterRefused: filterRefused, FilterFinishErr: filterFinishErr}
}
func ownedGuardPTYMarker(raw []byte, marker string) bool {
	lines := bytes.Split(raw, []byte{'\n'})
	for _, line := range lines[:len(lines)-1] {
		if bytes.Equal(bytes.TrimSuffix(line, []byte{'\r'}), []byte(marker)) {
			return true
		}
	}
	return false
}

type onlinePTYNativeProof struct {
	Kind               string `json:"kind"`
	Image              string `json:"image"`
	PolicySHA          string `json:"policy_sha256"`
	Transaction        string `json:"transaction"`
	FilesExact         bool   `json:"files_exact"`
	StatusUnverified   bool   `json:"status_unverified"`
	TerminalRestored   bool   `json:"terminal_restored"`
	ExactCleanup       bool   `json:"exact_cleanup"`
	NoOfflineAuthority bool   `json:"no_offline_authority"`
	RealAgent          bool   `json:"real_agent"`
	FullProduct        bool   `json:"full_product_completion"`
}

func TestOnlineCodexPTYNative(t *testing.T) {
	image := os.Getenv("ANV_TEST_ONLINE_IMAGE")
	if os.Getenv("ANV_REQUIRE_ONLINE_NATIVE") != "1" && image == "" {
		t.Skip("explicit root native Codex PTY tool acceptance required")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Fatal("actual root native Codex PTY acceptance required")
	}
	if !imageID.MatchString(image) || CheckOnlineOwnerPlatform() != nil {
		t.Fatal("native online PTY prerequisites refused")
	}
	policyPath := os.Getenv("ANV_TEST_ONLINE_POLICY")
	if !filepath.IsAbs(policyPath) {
		t.Fatal("explicit public policy path required")
	}
	raw := onlineNativeRead(t, policyPath, 16384)
	var policy OnlinePolicy
	if json.Unmarshal(raw, &policy) != nil || ValidateOnlinePolicy(policy) != nil {
		t.Fatal("public policy refused")
	}
	canonical, _ := json.Marshal(policy)
	if !bytes.Equal(bytes.TrimSuffix(raw, []byte{'\n'}), canonical) {
		t.Fatal("canonical policy required")
	}
	if os.Getenv("ANV_TEST_OWNED_GUARD_PTY_CHILD") == "online-tool" {
		onlineCodexPTYChild(t, image, policyPath, raw, policy)
		return
	}
	publicDir := os.Getenv("ANV_TEST_ONLINE_PTY_PUBLIC_DIR")
	if !filepath.IsAbs(publicDir) || filepath.Clean(publicDir) != publicDir {
		t.Fatal("explicit real public proof directory required")
	}
	publicInfo, e := os.Lstat(publicDir)
	if e != nil || !publicInfo.IsDir() || publicInfo.Mode()&os.ModeSymlink != 0 {
		t.Fatal("existing real public proof directory required")
	}
	publicRoot, e := os.OpenRoot(publicDir)
	if e != nil {
		t.Fatal("public proof directory open")
	}
	defer func() {
		if publicRoot.Close() != nil {
			t.Error("public proof directory close")
		}
	}()
	held, e := publicRoot.Open(".")
	if e != nil {
		t.Fatal("held public proof directory")
	}
	heldInfo, statError := held.Stat()
	closed := held.Close()
	if statError != nil || closed != nil || !os.SameFile(publicInfo, heldInfo) {
		t.Fatal("original public directory identity required")
	}
	if _, e := publicRoot.Lstat("public-native-pty-tool.json"); !os.IsNotExist(e) {
		t.Fatal("existing or unknown public proof retained")
	}
	parent := os.Getenv("ANV_TEST_ONLINE_EVIDENCE_DIR")
	if parent == "" {
		parent = os.TempDir()
	}
	if !filepath.IsAbs(parent) {
		t.Fatal("absolute retained evidence parent")
	}
	base, e := os.MkdirTemp(parent, "anv-online-codex-pty-")
	if e != nil {
		t.Fatal("fresh retained fixture")
	}
	t.Log("retained_native_codex_pty_fixture=" + base)
	observed := runOwnedGuardPTYControl(t, ownedGuardPTYControl{TestName: "TestOnlineCodexPTYNative", ChildMode: "online-tool", Image: image, PolicyPath: policyPath, Base: base, Ready: "ANV_ONLINE_TTY_CAPABILITY_READY", Pass: "ANV_ONLINE_TTY_CAPABILITY_PASS", Input: []byte("x\n"), Resize: true})
	var proof onlinePTYNativeProof
	if json.Unmarshal(observed.Proof, &proof) != nil {
		t.Fatal("private native proof parse")
	}
	encoded, _ := json.Marshal(proof)
	if !bytes.Equal(observed.Proof, append(encoded, '\n')) || proof.Kind != "anv-online-pty-tool-component-1" || proof.Image != image || proof.PolicySHA != onlineNativeDigest(raw) || !podmanTransaction("org.anv.run", proof.Transaction) || !proof.FilesExact || !proof.StatusUnverified || !proof.TerminalRestored || !proof.ExactCleanup || !proof.NoOfflineAuthority || proof.RealAgent || proof.FullProduct {
		t.Fatal("exact bounded native PTY proof required")
	}
	if !bytes.Equal(onlineNativeRead(t, policyPath, 16384), raw) {
		t.Fatal("original public policy changed")
	}
	now, e := os.Lstat(publicDir)
	if e != nil || !os.SameFile(publicInfo, now) || publicInfo.Mode() != now.Mode() {
		t.Fatal("original public directory changed")
	}
	publicFile, e := securefs.OpenRootFile(publicRoot, "public-native-pty-tool.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if e != nil {
		t.Fatal("exclusive public fixed proof creation")
	}
	modeError := publicFile.Chmod(0644)
	n, writeError := publicFile.Write(observed.Proof)
	syncError := publicFile.Sync()
	closeError := publicFile.Close()
	if modeError != nil || writeError != nil || n != len(observed.Proof) || syncError != nil || closeError != nil || securefs.SyncDirectory(publicRoot) != nil {
		t.Fatal("checked public fixed proof publication failed; new output retained")
	}
	t.Log("ANV_ONLINE_CODEX_PTY_TOOL_PASS")
}
func onlineCodexPTYChild(t *testing.T, image, policyPath string, policyRaw []byte, policy OnlinePolicy) {
	t.Helper()
	proofFile := ownedGuardPTYProof(t)
	defer func() {
		if proofFile.Close() != nil {
			t.Error("private proof close")
		}
	}()
	base := os.Getenv("ANV_TEST_OWNED_GUARD_PTY_BASE")
	if !filepath.IsAbs(base) {
		t.Fatal("fixed retained base required")
	}
	state := filepath.Join(base, "runtime")
	if InitRuntimeState(state) != nil {
		t.Fatal("fresh native PTY runtime")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	before, e := unix.IoctlGetTermios(0, unix.TCGETS)
	if e != nil {
		t.Fatal("original owned terminal state")
	}
	files := map[string][]byte{"capability.txt": []byte("ANV public interactive tool capability\n"), "retained.txt": []byte("retained public bytes\n")}
	auth := []byte("sk-anv-synthetic-pty-capability-only-not-provider-auth")
	result, e := WorkOnlineChangesPTYWithState(ctx, state, image, files, []string{"capability.txt", "retained.txt", "optional.txt"}, []string{"/usr/local/libexec/anv-codex-agent-pty", "--task", "ANV_ONLINE_TTY_CAPABILITY"}, policy, LimitedProviderAuth{LimitedProviderAuthPurpose, "openai-codex", auth}, os.Stdin, os.Stdout, os.Stderr)
	if e != nil {
		t.Fatal("actual guarded Codex PTY tool refused; state retained", e)
	}
	after, e := unix.IoctlGetTermios(0, unix.TCGETS)
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("owned terminal was not restored")
	}
	if result.GuestExitStatus != nil || !reflect.DeepEqual(result.Files, files) || !podmanTransaction("org.anv.run", result.Transaction) || ctx.Err() != nil {
		t.Fatal("guarded PTY result shape")
	}
	client := newDockerClient(t.TempDir())
	onlineNativeAbsent(t, ctx, client, result.Transaction)
	done := onlineNativeRead(t, filepath.Join(state, result.Transaction+".online.done"), 4096)
	if string(done) != "checked-online-container-volume-network-firewall-absent-1" {
		t.Fatal("checked native cleanup witness")
	}
	if _, e = os.Lstat(filepath.Join(state, result.Transaction+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("online PTY gained offline recovery authority")
	}
	for _, name := range []string{".online.intent.json", ".online.network", ".online.volume", ".online.container", ".online.done"} {
		if bytes.Contains(onlineNativeRead(t, filepath.Join(state, result.Transaction+name), 16384), auth) {
			t.Fatal("synthetic auth in journal")
		}
	}
	var intent struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(onlineNativeRead(t, filepath.Join(state, result.Transaction+".online.intent.json"), 16384), &intent) != nil || intent.Kind != "anv-direct-online-pty-workspace-1" {
		t.Fatal("distinct interactive journal kind required")
	}
	if !bytes.Equal(onlineNativeRead(t, policyPath, 16384), policyRaw) {
		t.Fatal("public policy changed")
	}
	proof := onlinePTYNativeProof{"anv-online-pty-tool-component-1", image, onlineNativeDigest(policyRaw), result.Transaction, true, true, true, true, true, false, false}
	encoded, _ := json.Marshal(proof)
	encoded = append(encoded, '\n')
	if n, e := proofFile.Write(encoded); e != nil || n != len(encoded) {
		t.Fatal("private proof publication")
	}
	fmt.Fprintln(os.Stderr, "ANV_NATIVE_ONLINE_PTY_CHILD_COMPLETE")
}

func TestOwnedGuardPTYControllerSynthetic(t *testing.T) {
	if os.Getenv("ANV_TEST_OWNED_GUARD_PTY_CHILD") == "controller-only" {
		proof := ownedGuardPTYProof(t)
		defer func() {
			if proof.Close() != nil {
				t.Error("proof close")
			}
		}()
		fmt.Fprintln(os.Stdout, "ANV_CONTROLLER_READY")
		var input [2]byte
		if _, e := io.ReadFull(os.Stdin, input[:]); e != nil || string(input[:]) != "x\n" {
			t.Fatal("fixed public input")
		}
		size, e := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
		if e != nil || size.Row != 40 || size.Col != 100 {
			t.Fatal("actual owned geometry")
		}
		raw := []byte("{\"kind\":\"synthetic-controller-only\",\"geometry\":true}\n")
		if n, e := proof.Write(raw); e != nil || n != len(raw) {
			t.Fatal("proof write")
		}
		fmt.Fprintln(os.Stdout, "ANV_CONTROLLER_PASS")
		return
	}
	for _, raw := range []string{"ANV_CONTROLLER_PASS", "prefixANV_CONTROLLER_PASS\n", "ANV_CONTROLLER_PASSsuffix\n"} {
		if ownedGuardPTYMarker([]byte(raw), "ANV_CONTROLLER_PASS") {
			t.Fatal("partial/nonexact marker accepted")
		}
	}
	for _, raw := range []string{"ANV_CONTROLLER_PASS\n", "prior\r\nANV_CONTROLLER_PASS\r\n"} {
		if !ownedGuardPTYMarker([]byte(raw), "ANV_CONTROLLER_PASS") {
			t.Fatal("complete exact marker refused")
		}
	}
	observed := runOwnedGuardPTYControl(t, ownedGuardPTYControl{TestName: "TestOwnedGuardPTYControllerSynthetic", ChildMode: "controller-only", Image: "sha256:" + strings.Repeat("a", 64), Base: t.TempDir(), Ready: "ANV_CONTROLLER_READY", Pass: "ANV_CONTROLLER_PASS", Input: []byte("x\n"), Resize: true})
	if string(observed.Proof) != "{\"kind\":\"synthetic-controller-only\",\"geometry\":true}\n" {
		t.Fatal("actual private proof mismatch")
	}
}
