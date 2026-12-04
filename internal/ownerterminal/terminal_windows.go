package ownerterminal

import (
	"context"
	"os"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var consoleKernel = windows.NewLazySystemDLL("kernel32.dll")
var consoleWindow = consoleKernel.NewProc("GetConsoleWindow")
var consoleProcesses = consoleKernel.NewProc("GetConsoleProcessList")
var consoleReadNowait = consoleKernel.NewProc("ReadConsoleInputExW")
var consoleCancelSync = consoleKernel.NewProc("CancelSynchronousIo")
var consoleHandleInformation = consoleKernel.NewProc("GetHandleInformation")

// Windows has native attached-console endpoints, not POSIX foreground process
// groups. Windows Terminal/ConPTY's hidden console HWND is valid attachment
// metadata; HWND focus equality would neither prove keyboard routing nor admit
// that native profile. No global keyboard hook or terminal-query reply is used.
type consoleLease struct {
	window        windows.HWND
	host, session uint32
	processes     []uint32
}

func currentConsoleLease() (consoleLease, error) {
	hwnd, _, _ := consoleWindow.Call()
	if hwnd == 0 {
		return consoleLease{}, Err
	}
	var host, ownSession, hostSession uint32
	if tid, e := windows.GetWindowThreadProcessId(windows.HWND(hwnd), &host); e != nil || tid == 0 || host == 0 {
		return consoleLease{}, Err
	}
	if windows.ProcessIdToSessionId(uint32(os.Getpid()), &ownSession) != nil || windows.ProcessIdToSessionId(host, &hostSession) != nil || ownSession != hostSession {
		return consoleLease{}, Err
	}
	var pids [64]uint32
	count, _, _ := consoleProcesses.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	runtime.KeepAlive(pids)
	n := uint32(count)
	if n == 0 || n > uint32(len(pids)) {
		return consoleLease{}, Err
	}
	processes := append([]uint32(nil), pids[:int(n)]...)
	sort.Slice(processes, func(i, j int) bool { return processes[i] < processes[j] })
	if !slices.Contains(processes, uint32(os.Getpid())) {
		return consoleLease{}, Err
	}
	for i, pid := range processes {
		if pid == 0 || i > 0 && processes[i-1] == pid {
			return consoleLease{}, Err
		}
	}
	return consoleLease{windows.HWND(hwnd), host, ownSession, processes}, nil
}

func (l consoleLease) current() bool {
	now, e := currentConsoleLease()
	return e == nil && l.window == now.window && l.host == now.host && l.session == now.session && slices.Equal(l.processes, now.processes)
}

type windowsTerminal struct {
	lease                                              sync.RWMutex
	readMu, writeMu                                    sync.Mutex
	input, output                                      windows.Handle
	originalInput, originalOutput, rawInput, rawOutput uint32
	console                                            consoleLease
	raw, closed                                        bool
	failed                                             atomic.Bool
	final                                              error
	done                                               chan struct{}
	keys                                               windowsKeys
}

func noninheritedConsoleHandle(h windows.Handle) bool {
	var flags uint32
	ok, _, _ := consoleHandleInformation.Call(uintptr(h), uintptr(unsafe.Pointer(&flags)))
	return uint32(ok) != 0 && flags&windows.HANDLE_FLAG_INHERIT == 0
}

func duplicateConsoleFile(f *os.File) (windows.Handle, uint32, error) {
	if f == nil {
		return 0, 0, Err
	}
	control, e := f.SyscallConn()
	if e != nil {
		return 0, 0, Err
	}
	var owned windows.Handle
	var original uint32
	var inner error
	e = control.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		kind, fe := windows.GetFileType(h)
		if fe != nil || kind != windows.FILE_TYPE_CHAR || windows.GetConsoleMode(h, &original) != nil {
			inner = Err
			return
		}
		inner = windows.DuplicateHandle(windows.CurrentProcess(), h, windows.CurrentProcess(), &owned, 0, false, windows.DUPLICATE_SAME_ACCESS)
	})
	var mode uint32
	if e != nil || inner != nil || owned == 0 || !noninheritedConsoleHandle(owned) || windows.GetConsoleMode(owned, &mode) != nil || mode != original {
		if owned != 0 {
			_ = windows.CloseHandle(owned)
		}
		return 0, 0, Err
	}
	return owned, original, nil
}

func openNative() (nativeTerminal, error) {
	for _, proc := range []*windows.LazyProc{consoleWindow, consoleProcesses, consoleReadNowait, consoleCancelSync, consoleHandleInformation} {
		if proc.Find() != nil {
			return nil, Err
		}
	}
	initial, e := currentConsoleLease()
	if e != nil {
		return nil, Err
	}
	t := &windowsTerminal{console: initial, done: make(chan struct{})}
	t.input, t.originalInput, e = duplicateConsoleFile(os.Stdin)
	if e != nil {
		return nil, Err
	}
	t.output, t.originalOutput, e = duplicateConsoleFile(os.Stdout)
	if e != nil {
		_ = windows.CloseHandle(t.input)
		return nil, Err
	}
	// GetConsoleMode applies to input and output buffers. Establish the input
	// role separately without consuming any keyboard/typeahead records; size()
	// below independently establishes the screen-buffer output role.
	var events uint32
	if windows.GetNumberOfConsoleInputEvents(t.input, &events) != nil {
		_ = t.finish()
		return nil, Err
	}
	if !t.currentLocked() {
		_ = t.finish()
		return nil, Err
	}
	if _, _, e = t.size(); e != nil {
		_ = t.finish()
		return nil, Err
	}
	return t, nil
}

// Caller holds the lease lock. All checks use the owned references, never a
// borrowed handle integer which can be closed and reused by unrelated I/O.
func (t *windowsTerminal) currentLocked() bool {
	if t.closed || !t.console.current() {
		return false
	}
	var in, out uint32
	if windows.GetConsoleMode(t.input, &in) != nil || windows.GetConsoleMode(t.output, &out) != nil {
		return false
	}
	if t.raw {
		return in == t.rawInput && out == t.rawOutput
	}
	return in == t.originalInput && out == t.originalOutput
}

func (t *windowsTerminal) enterRaw() error {
	t.lease.Lock()
	defer t.lease.Unlock()
	if t.raw || !t.currentLocked() {
		t.failed.Store(true)
		return Err
	}
	t.rawInput = t.originalInput &^ (windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_QUICK_EDIT_MODE | windows.ENABLE_MOUSE_INPUT | windows.ENABLE_INSERT_MODE | windows.ENABLE_VIRTUAL_TERMINAL_INPUT)
	t.rawInput |= windows.ENABLE_EXTENDED_FLAGS | windows.ENABLE_WINDOW_INPUT
	t.rawOutput = t.originalOutput | windows.ENABLE_PROCESSED_OUTPUT | windows.ENABLE_WRAP_AT_EOL_OUTPUT | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	// Mark restoration necessary before the first mode change. Failed partial
	// setup is restored via these owned handles by finish, with checked status.
	t.raw = true
	if windows.SetConsoleMode(t.input, t.rawInput) != nil || windows.SetConsoleMode(t.output, t.rawOutput) != nil || !t.currentLocked() {
		t.failed.Store(true)
		return Err
	}
	return nil
}

func (t *windowsTerminal) size() (uint16, uint16, error) {
	t.lease.RLock()
	defer t.lease.RUnlock()
	if !t.currentLocked() {
		return 0, 0, Err
	}
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(t.output, &info) != nil {
		return 0, 0, Err
	}
	return windowsViewport(info)
}

func windowsViewport(info windows.ConsoleScreenBufferInfo) (uint16, uint16, error) {
	rows, columns := int(info.Window.Bottom)-int(info.Window.Top)+1, int(info.Window.Right)-int(info.Window.Left)+1
	if info.Window.Left < 0 || info.Window.Top < 0 || info.Window.Right >= info.Size.X || info.Window.Bottom >= info.Size.Y || rows < 1 || columns < 1 || rows > 4096 || columns > 4096 {
		return 0, 0, Err
	}
	return uint16(rows), uint16(columns), nil
}

// INPUT_RECORD has a four-byte event header and a sixteen-byte event union.
// This layout overlays KEY_EVENT_RECORD, including its UTF16 code unit.
type windowsInputRecord struct {
	kind                        uint16
	padding                     uint16
	down                        int32
	repeat, virtual, scan, char uint16
	control                     uint32
}

func (t *windowsTerminal) read(ctx context.Context, dst []byte) (int, error) {
	if ctx == nil {
		return 0, Err
	}
	t.readMu.Lock()
	defer t.readMu.Unlock()
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		t.lease.RLock()
		if !t.raw || !t.currentLocked() {
			closed := t.closed
			t.lease.RUnlock()
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if closed {
				return 0, Err
			}
			t.failed.Store(true)
			return 0, Err
		}
		if len(dst) == 0 {
			t.lease.RUnlock()
			return 0, nil
		}
		if n := t.keys.take(dst); n > 0 {
			t.lease.RUnlock()
			return n, nil
		}
		var record windowsInputRecord
		var count uint32
		// Documented NOWAIT is atomic and returns zero records immediately. It
		// removes records without a count/peek-then-blocking-read race, including
		// when another trusted console participant consumes input concurrently.
		ok, _, _ := consoleReadNowait.Call(uintptr(t.input), uintptr(unsafe.Pointer(&record)), 1, uintptr(unsafe.Pointer(&count)), 2)
		runtime.KeepAlive(record)
		t.lease.RUnlock()
		if uint32(ok) == 0 || count > 1 {
			t.failed.Store(true)
			return 0, Err
		}
		if count == 1 {
			if t.keys.feed(record) != nil {
				t.failed.Store(true)
				return 0, Err
			}
			continue
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-t.done:
			timer.Stop()
			return 0, Err
		case <-timer.C:
		}
	}
}

type consoleWriteResult struct {
	n         uint32
	err       error
	attempted bool
}

// A single exact native write owns one pinned OS thread. Cancellation retries
// cover ERROR_NOT_FOUND before the native call starts. The caller joins the
// request and stops cancellation before releasing the owned thread handle or
// allowing its OS thread to return to Go's pool. No detached writer/threadkill.
func writeConsoleJoined(ctx context.Context, handle windows.Handle, text []uint16) (bool, error) {
	if ctx == nil || ctx.Err() != nil || len(text) == 0 || len(text) > 4096 {
		return false, Err
	}
	ready := make(chan struct {
		thread windows.Handle
		err    error
	}, 1)
	start, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	result := make(chan consoleWriteResult, 1)
	go func() {
		runtime.LockOSThread()
		defer close(joined)
		defer runtime.UnlockOSThread()
		var thread windows.Handle
		e := windows.DuplicateHandle(windows.CurrentProcess(), windows.CurrentThread(), windows.CurrentProcess(), &thread, 0, false, windows.DUPLICATE_SAME_ACCESS)
		if e == nil && !noninheritedConsoleHandle(thread) {
			e = Err
		}
		ready <- struct {
			thread windows.Handle
			err    error
		}{thread, e}
		<-start
		var n uint32
		attempted := false
		if e == nil && ctx.Err() == nil {
			attempted = true
			e = windows.WriteConsole(handle, &text[0], uint32(len(text)), &n, nil)
		} else {
			e = Err
		}
		result <- consoleWriteResult{n, e, attempted}
		<-release
	}()
	owner := <-ready
	close(start)
	var finished consoleWriteResult
	canceled := false
	cancellationMatched := false
	select {
	case finished = <-result:
	case <-ctx.Done():
		canceled = true
		for {
			if owner.thread != 0 {
				ok, _, e := consoleCancelSync.Call(uintptr(owner.thread))
				if uint32(ok) != 0 {
					cancellationMatched = true
				}
				if uint32(ok) == 0 && e != windows.ERROR_NOT_FOUND {
					owner.err = Err
				}
			}
			timer := time.NewTimer(time.Millisecond)
			select {
			case finished = <-result:
				timer.Stop()
			case <-timer.C:
				continue
			}
			break
		}
	}
	if owner.thread != 0 && windows.CloseHandle(owner.thread) != nil {
		owner.err = Err
	}
	close(release)
	<-joined
	if canceled || ctx.Err() != nil || owner.err != nil || finished.err != nil || int(finished.n) != len(text) {
		return canceled && finished.attempted && cancellationMatched, Err
	}
	return false, nil
}

func (t *windowsTerminal) write(ctx context.Context, src []byte) (int, error) {
	if ctx == nil || ctx.Err() != nil || len(src) > 65536+maxSequence+utf8.UTFMax || !utf8.Valid(src) {
		return 0, Err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.lease.RLock()
	defer t.lease.RUnlock()
	if !t.raw || !t.currentLocked() {
		t.failed.Store(true)
		return 0, Err
	}
	if len(src) == 0 {
		return 0, nil
	}
	// Console UTF16 APIs leave both process/console codepages unchanged.
	text := utf16.Encode([]rune(string(src)))
	defer clear(text)
	for start := 0; start < len(text); {
		end := start + 4096
		if end > len(text) {
			end = len(text)
		}
		if end < len(text) && text[end-1] >= 0xd800 && text[end-1] <= 0xdbff {
			end--
		}
		if _, e := writeConsoleJoined(ctx, t.output, text[start:end]); e != nil || !t.currentLocked() {
			t.failed.Store(true)
			return 0, Err
		}
		start = end
	}
	return len(src), nil
}

func (t *windowsTerminal) finish() error {
	t.lease.Lock()
	defer t.lease.Unlock()
	if t.closed {
		return t.final
	}
	if !t.currentLocked() {
		t.failed.Store(true)
	}
	t.closed = true
	close(t.done)
	if t.raw {
		for _, item := range []struct {
			handle windows.Handle
			mode   uint32
		}{{t.input, t.originalInput}, {t.output, t.originalOutput}} {
			var restored uint32
			if windows.SetConsoleMode(item.handle, item.mode) != nil || windows.GetConsoleMode(item.handle, &restored) != nil || restored != item.mode {
				t.failed.Store(true)
			}
		}
	}
	for _, handle := range []windows.Handle{t.input, t.output} {
		if windows.CloseHandle(handle) != nil {
			t.failed.Store(true)
		}
	}
	if t.failed.Load() {
		t.final = Err
	}
	return t.final
}
