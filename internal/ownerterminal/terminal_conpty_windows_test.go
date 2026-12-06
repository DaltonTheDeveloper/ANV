package ownerterminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// These controls create only a private owned ConPTY and its exact test child.
// They never allocate/attach a console in the host, replace host stdio, change
// global keyboard routing or claim VM/guest/credential qualification.
func TestOwnerTerminalWindowsOwnedConPTY(t *testing.T) {
	for _, mode := range []string{"io-restore", "foreign-mode-restore", "write-cancel"} {
		t.Run(mode, func(t *testing.T) { runOwnedConsoleChild(t, mode) })
	}
}

// Failed test cleanup retains these exact private resources and witnesses for
// the lifetime of this test process. Nothing polls by PID, retries closed handle
// integers or adopts/reuses a retained cohort. A void native close can remain
// pending; its existing drain remains live until that exact closer completes.
type retainedConsoleTest struct {
	process                                                 windows.ProcessInformation
	console, inputRead, inputWrite, outputRead, outputWrite windows.Handle
	root                                                    string
	closeDone                                               <-chan struct{}
	drained                                                 <-chan error
	paused, stop                                            *atomic.Bool
}

var retainedConsoleTests struct {
	sync.Mutex
	fixtures []retainedConsoleTest
}

func waitOwnedConsoleClose(done <-chan struct{}, deadline time.Time) bool {
	select {
	case <-done:
		return true
	default:
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return false
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func TestOwnerTerminalWindowsOwnedCloseWaitIsBounded(t *testing.T) {
	// An inert stand-in for a void native closer proves the caller deadline;
	// this is not a claim of native ConPTY cancellation or cleanup acceptance.
	release, done := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	go func() { <-release; close(done) }()
	started := time.Now()
	if waitOwnedConsoleClose(done, time.Now().Add(10*time.Millisecond)) || time.Since(started) > 2*time.Second {
		t.Fatal("unknown close did not return bounded refusal")
	}
	close(release)
	if !waitOwnedConsoleClose(done, time.Now().Add(time.Second)) {
		t.Fatal("exact inert closer did not join")
	}
	if !waitOwnedConsoleClose(done, time.Now().Add(-time.Second)) {
		t.Fatal("already joined closer lost")
	}
}

func runOwnedConsoleChild(t *testing.T, mode string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	root, e := os.MkdirTemp("", "anv-owner-conpty-test-")
	if e != nil {
		t.Fatal("owned console fixture directory")
	}
	retained := false
	defer func() {
		if !retained {
			if os.RemoveAll(root) != nil {
				t.Error("owned console fixture directory cleanup")
			}
			if !t.Failed() {
				t.Log("ANV_OWNED_WINDOWS_CONPTY_" + strings.ToUpper(strings.ReplaceAll(mode, "-", "_")) + "_PASS")
			}
		}
	}()
	receipt := filepath.Join(root, "receipt")
	var inputRead, inputWrite, outputRead, outputWrite windows.Handle
	if windows.CreatePipe(&inputRead, &inputWrite, nil, 0) != nil {
		t.Fatal("owned console input pipe")
	}
	if windows.CreatePipe(&outputRead, &outputWrite, nil, 0) != nil {
		if windows.CloseHandle(inputRead) != nil {
			t.Error("owned input read close")
		}
		if windows.CloseHandle(inputWrite) != nil {
			t.Error("owned input write close")
		}
		t.Fatal("owned console output pipe")
	}
	var console windows.Handle
	if e := windows.CreatePseudoConsole(windows.Coord{X: 80, Y: 24}, inputRead, outputWrite, 0, &console); e != nil {
		for _, handle := range []windows.Handle{inputRead, inputWrite, outputWrite, outputRead} {
			if windows.CloseHandle(handle) != nil {
				t.Error("owned pipe close after constructor refusal")
			}
		}
		t.Fatal("native owned ConPTY required", e)
	}
	var paused, stop atomic.Bool
	drained := make(chan error, 1)
	var outputClose sync.Once
	var outputCloseError error
	closeOutput := func() error {
		outputClose.Do(func() { outputCloseError = windows.CloseHandle(outputRead) })
		return outputCloseError
	}
	go func() {
		e := drainOwnedConsole(outputRead, &paused, &stop)
		if ce := closeOutput(); e == nil {
			e = ce
		}
		drained <- e
	}()
	var process windows.ProcessInformation
	defer func() {
		paused.Store(false)
		var closeDone <-chan struct{}
		retain := func(stage string) {
			t.Error("owned console cleanup unknown; exact fixture and witnesses retained", stage)
			retained = true
			retainedConsoleTests.Lock()
			retainedConsoleTests.fixtures = append(retainedConsoleTests.fixtures, retainedConsoleTest{process, console, inputRead, inputWrite, outputRead, outputWrite, root, closeDone, drained, &paused, &stop})
			retainedConsoleTests.Unlock()
		}
		if process.Process != 0 {
			status, err := windows.WaitForSingleObject(process.Process, 0)
			if err != nil || status != windows.WAIT_OBJECT_0 && status != uint32(windows.WAIT_TIMEOUT) {
				retain("child-witness-wait")
				return
			}
			if status != windows.WAIT_OBJECT_0 {
				if windows.TerminateProcess(process.Process, 1) != nil {
					t.Error("exact owned child termination request failed")
				}
				remaining := time.Until(deadline)
				milliseconds := uint32(0)
				if remaining > 0 {
					milliseconds = uint32(remaining / time.Millisecond)
				}
				status, err = windows.WaitForSingleObject(process.Process, milliseconds)
				if err != nil || status != windows.WAIT_OBJECT_0 {
					retain("child-not-joined")
					return
				}
			}
		}
		// Keep the exact child process/thread witness until both native close and
		// its output drain have joined. The host copies must close to permit EOF.
		if windows.CloseHandle(inputRead) != nil {
			t.Error("owned input read close")
		}
		if windows.CloseHandle(outputWrite) != nil {
			t.Error("owned output write close")
		}
		closed := make(chan struct{})
		closeDone = closed
		go func() { windows.ClosePseudoConsole(console); close(closed) }()
		if !waitOwnedConsoleClose(closeDone, deadline) {
			retain("pseudoconsole-close-pending")
			return
		}
		remaining := time.Until(deadline)
		if remaining < 0 {
			remaining = 0
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case e := <-drained:
			if e != nil {
				t.Error("owned output drain", e)
			}
		case <-timer.C:
			stop.Store(true)
			retain("output-drain-pending")
			return
		}
		if closeOutput() != nil {
			t.Error("owned output handle close")
		}
		if windows.CloseHandle(inputWrite) != nil {
			t.Error("owned input write close")
		}
		if process.Thread != 0 {
			if windows.CloseHandle(process.Thread) != nil {
				t.Error("owned child thread handle close")
			}
		}
		if process.Process != 0 {
			if windows.CloseHandle(process.Process) != nil {
				t.Error("owned child process handle close")
			}
		}
	}()
	attributes, e := windows.NewProcThreadAttributeList(1)
	if e != nil {
		t.Fatal(e)
	}
	defer attributes.Delete()
	// This specific attribute takes HPCON itself as lpValue, not &HPCON.
	// Keep it an opaque uintptr, not a fabricated Go pointer to native memory.
	ok, _, e := consoleKernel.NewProc("UpdateProcThreadAttribute").Call(uintptr(unsafe.Pointer(attributes.List())), 0, windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(console), unsafe.Sizeof(console), 0, 0)
	if uint32(ok) == 0 {
		t.Fatal("owned pseudoconsole attribute", e)
	}
	windowsDir, e := windows.GetWindowsDirectory()
	if e != nil {
		t.Fatal(e)
	}
	env := []string{"ANV_OWNER_TERMINAL_CHILD_MODE=" + mode, "ANV_OWNER_TERMINAL_CHILD_RECEIPT=" + receipt, "SystemRoot=" + windowsDir}
	sort.Strings(env)
	environment := utf16.Encode([]rune(strings.Join(env, "\x00") + "\x00\x00"))
	command, e := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{os.Args[0], "-test.run=^TestOwnerTerminalWindowsConPTYChild$"}))
	if e != nil {
		t.Fatal(e)
	}
	application, e := windows.UTF16PtrFromString(os.Args[0])
	if e != nil {
		t.Fatal(e)
	}
	// The test controller has redirected stdio under native_core. Explicit NULL
	// child std handles prevent inheriting that redirected table into the ConPTY;
	// Windows supplies original console endpoints before the child starts. No
	// host/global handle replacement or production admission fallback occurs.
	// https://github.com/microsoft/terminal/issues/11276
	startup := windows.StartupInfoEx{StartupInfo: windows.StartupInfo{
		Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES,
		StdInput: 0, StdOutput: 0, StdErr: 0,
	}, ProcThreadAttributeList: attributes.List()}
	if e = windows.CreateProcess(application, command, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &environment[0], nil, &startup.StartupInfo, &process); e != nil {
		t.Fatal("exact owned console child", e)
	}
	runtime.KeepAlive(environment)
	runtime.KeepAlive(attributes)
	wait := func(stage string) {
		for {
			if _, e := os.Stat(receipt + "." + stage); e == nil {
				return
			}
			if status, _ := windows.WaitForSingleObject(process.Process, 0); status == windows.WAIT_OBJECT_0 {
				refused, _ := os.ReadFile(receipt + ".refused")
				var closed struct {
					Stage string `json:"stage"`
				}
				_ = json.Unmarshal(refused, &closed)
				t.Fatal("owned console child exited before fixed stage", stage, "closed control stage", closed.Stage)
			}
			if time.Now().After(deadline) {
				t.Fatal("owned console child fixed-stage deadline", stage)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	write := func(data []byte) {
		var n uint32
		if windows.WriteFile(inputWrite, data, &n, nil) != nil || int(n) != len(data) {
			t.Fatal("owned console synthetic input")
		}
	}
	wait("ready")
	if mode == "io-restore" {
		write([]byte("A😀\x1b[A"))
		wait("resize-ready")
		if windows.ResizePseudoConsole(console, windows.Coord{X: 91, Y: 37}) != nil {
			t.Fatal("owned console resize")
		}
		write([]byte("r"))
	} else if mode == "write-cancel" {
		paused.Store(true)
		write([]byte("s"))
		wait("cancel-joined")
		paused.Store(false)
		write([]byte("r"))
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.Fatal("owned console deadline")
	}
	status, e := windows.WaitForSingleObject(process.Process, uint32(remaining/time.Millisecond))
	if e != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatal("owned console exact child join", e)
	}
	var code uint32
	if windows.GetExitCodeProcess(process.Process, &code) != nil || code != 0 {
		refused, _ := os.ReadFile(receipt + ".refused")
		var closed struct {
			Stage string `json:"stage"`
		}
		_ = json.Unmarshal(refused, &closed)
		t.Fatal("owned console child control refused", code, "closed control stage", closed.Stage)
	}
	final, e := os.ReadFile(receipt + ".final")
	if e != nil {
		t.Fatal(e)
	}
	var facts struct {
		Passed        bool   `json:"passed"`
		NativeConsole bool   `json:"native_console"`
		Mode          string `json:"mode"`
	}
	if json.Unmarshal(final, &facts) != nil || !facts.Passed || !facts.NativeConsole || facts.Mode != mode {
		t.Fatal("owned native console fixed receipt")
	}
}

func drainOwnedConsole(handle windows.Handle, paused, stop *atomic.Bool) error {
	peek := consoleKernel.NewProc("PeekNamedPipe")
	var data [8192]byte
	for {
		if stop.Load() {
			return nil
		}
		if paused.Load() {
			time.Sleep(time.Millisecond)
			continue
		}
		var count uint32
		ok, _, e := peek.Call(uintptr(handle), 0, 0, 0, uintptr(unsafe.Pointer(&count)), 0)
		if uint32(ok) == 0 {
			if e == windows.ERROR_BROKEN_PIPE || e == windows.ERROR_NO_DATA {
				return nil
			}
			return Err
		}
		if count == 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		if count > uint32(len(data)) {
			count = uint32(len(data))
		}
		var n uint32
		// This exact owned local pipe has one reader. A writer can only add
		// bytes between Peek and Read; no borrowed/global input is involved.
		if windows.ReadFile(handle, data[:count], &n, nil) != nil {
			return Err
		}
	}
}

func TestOwnerTerminalWindowsConPTYChild(t *testing.T) {
	mode := os.Getenv("ANV_OWNER_TERMINAL_CHILD_MODE")
	if mode == "" {
		return
	}
	receipt := os.Getenv("ANV_OWNER_TERMINAL_CHILD_RECEIPT")
	stage := "console-attachment"
	publish := func(stage string) {
		if e := os.WriteFile(receipt+"."+stage, []byte("fixed native test stage\n"), 0600); e != nil {
			os.Exit(2)
		}
	}
	fail := func() {
		raw, _ := json.Marshal(struct {
			Stage string `json:"stage"`
		}{stage})
		_ = os.WriteFile(receipt+".refused", raw, 0600)
		os.Exit(1)
	}
	if _, e := currentConsoleLease(); e != nil {
		fail()
	}
	stage = "input-endpoint"
	input, inMode, e := duplicateConsoleFile(os.Stdin)
	if e != nil {
		fail()
	}
	defer windows.CloseHandle(input)
	stage = "output-endpoint"
	output, outMode, e := duplicateConsoleFile(os.Stdout)
	if e != nil {
		fail()
	}
	defer windows.CloseHandle(output)
	stage = "session-open"
	s, e := Open()
	if e != nil {
		fail()
	}
	native := s.(*session).native.(*windowsTerminal)
	inCP, inCPError := windows.GetConsoleCP()
	outCP, outCPError := windows.GetConsoleOutputCP()
	if inCPError != nil || outCPError != nil || inCP == 0 || outCP == 0 {
		fail()
	}
	if !noninheritedConsoleHandle(native.input) || !noninheritedConsoleHandle(native.output) {
		fail()
	}
	stage = "initial-viewport"
	if rows, cols, e := s.Size(); e != nil || rows != 24 || cols != 80 {
		fail()
	}
	stage = "enter-raw"
	if s.EnterRaw() != nil {
		fail()
	}
	stage = "input-cancellation"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	_, e = s.Read(ctx, make([]byte, 32))
	cancel()
	if !errors.Is(e, context.DeadlineExceeded) || native.failed.Load() {
		fail()
	}
	publish("ready")
	readWithin := func(ctx context.Context, expected string) {
		var got []byte
		for len(got) < len(expected) {
			var part [32]byte
			limit := len(expected) - len(got)
			if limit > len(part) {
				limit = len(part)
			}
			n, e := s.Read(ctx, part[:limit])
			if e != nil {
				fail()
			}
			got = append(got, part[:n]...)
		}
		if string(got) != expected {
			fail()
		}
	}
	readExact := func(expected string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		readWithin(ctx, expected)
	}
	expectFailure := false
	switch mode {
	case "io-restore":
		// Fixed stage labels share the original combined five-second budget;
		// they diagnose missing text without accepting slower/weaker input.
		keysContext, cancelKeys := context.WithTimeout(context.Background(), 5*time.Second)
		stage = "ascii-input"
		readWithin(keysContext, "A")
		stage = "unicode-input"
		readWithin(keysContext, "😀")
		stage = "arrow-input"
		readWithin(keysContext, "\x1b[A")
		cancelKeys()
		publish("resize-ready")
		readExact("r")
		stage = "resized-viewport"
		if rows, cols, e := s.Size(); e != nil || rows != 37 || cols != 91 {
			fail()
		}
		if n, e := s.Write(context.Background(), []byte("public😀\r\n\x1b[31mcolor\x1b[0m")); e != nil || n == 0 {
			fail()
		}
	case "foreign-mode-restore":
		stage = "foreign-mode-control"
		if windows.SetConsoleMode(input, native.rawInput^windows.ENABLE_INSERT_MODE) != nil {
			fail()
		}
		expectFailure = true
	case "write-cancel":
		stage = "joined-write-cancellation"
		readExact("s")
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		text := utf16.Encode([]rune(strings.Repeat("x", 4096)))
		matched := false
		for count := 0; count < 2048; count++ {
			observed, e := writeConsoleJoined(ctx, native.output, text)
			if e != nil {
				matched = observed
				break
			}
		}
		cancel()
		clear(text)
		if !matched {
			fail()
		}
		// The exact writer/thread/cancel caller has joined. Resume draining
		// before reset/restore, and mark the canceled output as non-qualifying.
		native.failed.Store(true)
		publish("cancel-joined")
		readExact("r")
		expectFailure = true
	default:
		fail()
	}
	// Closing the borrowed standard handles cannot redirect restoration or a
	// later owned close to a reused unrelated file handle.
	stage = "borrowed-handle-custody"
	if os.Stdin.Close() != nil || os.Stdout.Close() != nil {
		fail()
	}
	foreign, e := os.CreateTemp(filepath.Dir(receipt), "retained-public-")
	if e != nil {
		fail()
	}
	defer foreign.Close()
	finished := s.Finish()
	stage = "checked-mode-restore"
	if (finished != nil) != expectFailure || (s.Finish() != nil) != expectFailure {
		fail()
	}
	var restoredIn, restoredOut uint32
	if windows.GetConsoleMode(input, &restoredIn) != nil || windows.GetConsoleMode(output, &restoredOut) != nil || restoredIn != inMode || restoredOut != outMode {
		fail()
	}
	if now, _ := windows.GetConsoleCP(); now != inCP {
		fail()
	}
	if now, _ := windows.GetConsoleOutputCP(); now != outCP {
		fail()
	}
	if _, e = foreign.Write([]byte("retained")); e != nil {
		fail()
	}
	if _, e = foreign.Seek(0, 0); e != nil {
		fail()
	}
	check := make([]byte, 8)
	if _, e = foreign.Read(check); e != nil || !bytes.Equal(check, []byte("retained")) {
		fail()
	}
	if foreign.Close() != nil || windows.CloseHandle(input) != nil || windows.CloseHandle(output) != nil {
		fail()
	}
	final, _ := json.Marshal(map[string]any{"passed": true, "native_console": true, "mode": mode})
	if os.WriteFile(receipt+".final", final, 0600) != nil {
		fail()
	}
	os.Exit(0)
}
