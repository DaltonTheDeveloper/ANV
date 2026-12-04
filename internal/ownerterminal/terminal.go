// Package ownerterminal owns an explicitly selected native owner terminal.
// POSIX adapters require its current foreground process group; Windows requires
// native attached-console endpoint/session custody, not a POSIX group claim.
// It never substitutes process-global stdin/stdout. Live keyboard/display bytes
// are not a secret-redaction or universal credential-protection boundary.
package ownerterminal

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"
)

var Err = errors.New("owner terminal refused; no result or cleanup authority")
var owner sync.Mutex

// Session is a foreground terminal with checked restoration. Size is rows,
// columns. Read/Write require EnterRaw; callers cancel and join their I/O before
// Finish and must check Finish before publishing any result.
type Session interface {
	Read(context.Context, []byte) (int, error)
	Write(context.Context, []byte) (int, error)
	Size() (uint16, uint16, error)
	EnterRaw() error
	Finish() error
}

type nativeTerminal interface {
	read(context.Context, []byte) (int, error)
	write(context.Context, []byte) (int, error)
	size() (uint16, uint16, error)
	enterRaw() error
	finish() error
}

type session struct {
	native                nativeTerminal
	state                 sync.Mutex
	write                 sync.Mutex
	finish                sync.Mutex
	life                  context.Context
	cancel                context.CancelFunc
	filter                screenFilter
	raw, finished, failed bool
	final                 error
	ownerHeld             bool
}

// Open captures owned native handles and state without entering raw mode.
func Open() (Session, error) {
	if !owner.TryLock() {
		return nil, Err
	}
	native, e := openNative()
	if e != nil {
		owner.Unlock()
		return nil, Err
	}
	life, cancel := context.WithCancel(context.Background())
	return &session{native: native, life: life, cancel: cancel, ownerHeld: true}, nil
}

func (s *session) operation(ctx context.Context) (context.Context, func(), error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, Err
	}
	s.state.Lock()
	valid := s.raw && !s.finished && !s.failed
	s.state.Unlock()
	if !valid {
		return nil, nil, Err
	}
	call, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.life, cancel)
	return call, func() { stop(); cancel() }, nil
}

func (s *session) Read(ctx context.Context, p []byte) (int, error) {
	call, done, e := s.operation(ctx)
	if e != nil {
		return 0, e
	}
	defer done()
	return s.native.read(call, p)
}

func (s *session) Write(ctx context.Context, p []byte) (int, error) {
	if len(p) > 65536 {
		return 0, s.reject()
	}
	s.write.Lock()
	defer s.write.Unlock()
	call, done, e := s.operation(ctx)
	if e != nil {
		return 0, e
	}
	defer done()
	filtered, e := s.filter.feed(p)
	if e != nil {
		return 0, s.reject()
	}
	if len(filtered) != 0 {
		n, e := s.native.write(call, filtered)
		if e != nil || n != len(filtered) {
			return 0, s.reject()
		}
	}
	return len(p), nil
}

func (s *session) reject() error {
	s.state.Lock()
	s.failed = true
	s.state.Unlock()
	return Err
}

func (s *session) Size() (uint16, uint16, error) {
	s.state.Lock()
	defer s.state.Unlock()
	if s.finished {
		return 0, 0, Err
	}
	rows, columns, e := s.native.size()
	if e != nil || rows == 0 || columns == 0 || rows > 4096 || columns > 4096 {
		return 0, 0, Err
	}
	return rows, columns, nil
}

func (s *session) EnterRaw() error {
	s.state.Lock()
	defer s.state.Unlock()
	if s.raw || s.finished || s.failed {
		return Err
	}
	if s.native.enterRaw() != nil {
		s.failed = true
		return Err
	}
	s.raw = true
	if prefix := displayEnrollment(); prefix != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		n, e := s.native.write(ctx, []byte(prefix))
		cancel()
		if e != nil || n != len(prefix) {
			s.failed = true
			return Err
		}
	}
	return nil
}

// Supported POSIX owner emulators must implement this UTF-8 selection. Native
// APIs cannot attest an arbitrary legacy emulator that ignores it. Windows
// uses wide WriteConsoleW, so UTF-8 bytes never enter an 8-bit terminal decoder.
func displayEnrollment() string {
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		return "\x1b%G"
	}
	return ""
}
func finishDisplayReset() string { return displayEnrollment() + displayReset }

// This is a fixed reviewed emulator baseline, not a query or an assertion that
// a previous screen/emulator configuration was captured/restored. Alternate
// screen and mouse modes are never admitted by the filter.
const displayReset = "\x1b[0m\x1b[?25h\x1b[?2004l\x1b[?2026l\x1b[r\x1b[0 q"

func (s *session) Finish() error {
	s.finish.Lock()
	defer s.finish.Unlock()
	s.state.Lock()
	if s.finished {
		e := s.final
		s.state.Unlock()
		return e
	}
	s.finished = true
	s.cancel()
	raw := s.raw
	s.state.Unlock()
	s.write.Lock()
	defer s.write.Unlock()
	s.state.Lock()
	failed := s.failed
	s.state.Unlock()
	if s.filter.end() != nil {
		failed = true
	}
	if raw {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		reset := finishDisplayReset()
		n, e := s.native.write(ctx, []byte(reset))
		cancel()
		if e != nil || n != len(reset) {
			failed = true
		}
	}
	if s.native.finish() != nil {
		failed = true
	}
	s.state.Lock()
	if failed {
		s.final = Err
	}
	e := s.final
	if e == nil && s.ownerHeld {
		s.ownerHeld = false
		owner.Unlock()
	}
	s.state.Unlock()
	return e
}
