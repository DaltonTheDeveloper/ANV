//go:build darwin

package ownerterminal

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDarwinSelectOwnedDescriptorDirectionBudgetAndFreshFrames(t *testing.T) {
	for _, event := range []int16{unix.POLLIN, unix.POLLOUT} {
		for _, fd := range []int{3, unix.FD_SETSIZE - 1} {
			for _, wait := range []time.Duration{time.Nanosecond, 1234567 * time.Nanosecond, 50 * time.Millisecond} {
				for _, ready := range []bool{false, true} {
					called := 0
					got, e := darwinSelectReady(fd, event, wait, func(n int, read, write, except *unix.FdSet, timeout *unix.Timeval) (int, error) {
						called++
						target := read
						if event == unix.POLLOUT {
							target = write
						}
						if n != fd+1 || except != nil || target == nil || (event == unix.POLLIN && write != nil) || (event == unix.POLLOUT && read != nil) {
							t.Fatal("foreign readiness descriptor/direction")
						}
						var expected unix.FdSet
						expected.Set(fd)
						if *target != expected || timeout.Sec != 0 || int64(timeout.Usec) != int64(wait/time.Microsecond) {
							t.Fatal("stale readiness set or extended budget")
						}
						// The kernel may mutate both structures. The next call must start fresh.
						timeout.Sec = 99
						if ready {
							return 1, nil
						}
						target.Zero()
						return 0, nil
					})
					if e != nil || got != ready || called != 1 {
						t.Fatal("single native readiness result changed")
					}
				}
			}
		}
	}
}

func TestDarwinSelectCancellationBeforeNativeCustody(t *testing.T) {
	// Cancellation must win before any native foreground/readiness operation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	terminal := &darwinTerminal{fd: -1, done: make(chan struct{})}
	if e := terminal.ready(ctx, -1, unix.POLLIN); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled readiness reached native custody")
	}
}

func TestDarwinSelectRejectsInvalidShapeAndReturnsInterruption(t *testing.T) {
	calls := 0
	call := func(int, *unix.FdSet, *unix.FdSet, *unix.FdSet, *unix.Timeval) (int, error) {
		calls++
		t.Fatal("invalid select input reached native call")
		return 0, nil
	}
	for _, fd := range []int{-1, 0, 1, 2, unix.FD_SETSIZE, math.MaxInt} {
		if ready, e := darwinSelectReady(fd, unix.POLLIN, time.Millisecond, call); e == nil || ready {
			t.Fatal("descriptor bound waived")
		}
	}
	for _, event := range []int16{0, unix.POLLIN | unix.POLLOUT, unix.POLLERR, unix.POLLHUP} {
		if ready, e := darwinSelectReady(3, event, time.Millisecond, call); e == nil || ready {
			t.Fatal("unknown direction accepted")
		}
	}
	for _, wait := range []time.Duration{-time.Nanosecond, 0, 50*time.Millisecond + 1, time.Duration(math.MaxInt64)} {
		if ready, e := darwinSelectReady(3, unix.POLLIN, wait, call); e == nil || ready {
			t.Fatal("readiness budget expanded")
		}
	}
	if ready, e := darwinSelectReady(3, unix.POLLIN, time.Millisecond, nil); e == nil || ready || calls != 0 {
		t.Fatal("invalid call acquired readiness")
	}
	for _, mode := range []string{"negative-count", "extra-count", "stale-timeout-set", "empty-ready-set", "foreign-bit", "native-error", "interrupted", "wrapped-interruption"} {
		called := 0
		sentinel := errors.New("synthetic native error")
		ready, e := darwinSelectReady(3, unix.POLLIN, time.Millisecond, func(_ int, read, _, _ *unix.FdSet, _ *unix.Timeval) (int, error) {
			called++
			switch mode {
			case "negative-count":
				return -1, nil
			case "extra-count":
				return 2, nil
			case "stale-timeout-set":
				return 0, nil
			case "empty-ready-set":
				read.Zero()
				return 1, nil
			case "foreign-bit":
				read.Set(4)
				return 1, nil
			case "native-error":
				return 0, sentinel
			case "interrupted":
				return 0, unix.EINTR
			case "wrapped-interruption":
				return 0, errors.Join(sentinel, unix.EINTR)
			}
			panic("closed fixture")
		})
		if e == nil || ready || called != 1 {
			t.Fatal("unknown select result or local retry accepted", mode)
		}
		if mode == "native-error" && e != sentinel {
			t.Fatal("native error changed")
		}
		if mode == "interrupted" && e != unix.EINTR {
			t.Fatal("literal interruption not returned to custody fences")
		}
		if mode == "wrapped-interruption" && (e == unix.EINTR || !errors.Is(e, sentinel)) {
			t.Fatal("wrapped interruption relabeled for retry")
		}
	}
}
