//go:build linux

package guard

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPIDFDPollInterruptedMeasurementBounds(t *testing.T) {
	type reply struct {
		n      int
		err    error
		events int16
	}
	for _, tc := range []struct {
		name    string
		replies []reply
		want    bool
		calls   int
	}{
		{"live", []reply{{0, nil, 0}}, true, 1},
		{"event", []reply{{1, nil, unix.POLLIN}}, false, 1},
		{"error", []reply{{-1, unix.EBADF, 0}}, false, 1},
		{"interrupted-live", []reply{{-1, unix.EINTR, 0}, {0, nil, 0}}, true, 2},
		{"last-attempt-live", []reply{{-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {-1, unix.EINTR, 0}, {0, nil, 0}}, true, 8},
		{"interrupted-event-data", []reply{{-1, unix.EINTR, unix.POLLIN}}, false, 1},
		{"interrupted-event", []reply{{-1, unix.EINTR, 0}, {1, nil, unix.POLLIN}}, false, 2},
		{"interrupted-error", []reply{{-1, unix.EINTR, 0}, {-1, unix.EIO, 0}}, false, 2},
		{"wrapped-interruption", []reply{{-1, errors.Join(unix.EINTR), 0}}, false, 1},
		{"contradictory-events", []reply{{0, nil, unix.POLLNVAL}}, false, 1},
		{"negative-result", []reply{{-1, nil, 0}}, false, 1},
		{"exhaustion", []reply{{-1, unix.EINTR, 0}}, false, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := pidfdLiveUsing(37, func(frame []unix.PollFd, timeout int) (int, error) {
				if calls >= tc.calls || timeout != 0 || len(frame) != 1 || frame[0].Fd != 37 || frame[0].Events != unix.POLLIN || frame[0].Revents != 0 {
					t.Fatal("unbounded/changed/nonfresh poll", calls, frame, timeout)
				}
				index := calls
				if index >= len(tc.replies) {
					index = len(tc.replies) - 1
				}
				r := tc.replies[index]
				calls++
				frame[0].Revents = r.events
				return r.n, r.err
			})
			if got != tc.want || calls != tc.calls {
				t.Fatal("measurement classification/bound", got, calls)
			}
		})
	}
	tooLarge := int64(1) << 32
	for _, fd := range []int{-1, int(tooLarge)} {
		if pidfdLiveUsing(fd, func([]unix.PollFd, int) (int, error) { t.Fatal("invalid fd dispatched"); return 0, nil }) {
			t.Fatal("invalid fd accepted")
		}
	}
	if pidfdLiveUsing(37, nil) {
		t.Fatal("nil poll accepted")
	}
	var prior []unix.PollFd
	calls := 0
	if !pidfdLiveUsing(37, func(frame []unix.PollFd, timeout int) (int, error) {
		calls++
		if prior != nil {
			prior[0].Revents = unix.POLLIN
		}
		if frame[0].Revents != 0 || frame[0].Fd != 37 || frame[0].Events != unix.POLLIN || timeout != 0 {
			t.Fatal("previous interrupted frame reused")
		}
		prior = frame
		if calls == 1 {
			return -1, unix.EINTR
		}
		return 0, nil
	}) || calls != 2 {
		t.Fatal("fresh frame positive", calls)
	}
}

func TestPIDFDPollFixtureChild(t *testing.T) {
	if os.Getenv("ANV_PIDFD_OWNED_CHILD") != "1" {
		return
	}
	if _, e := os.Stdout.WriteString("ready\n"); e != nil {
		os.Exit(2)
	}
	if _, e := io.Copy(io.Discard, os.Stdin); e != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

func TestPIDFDLiveAndTerminatedOwnedProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	inR, inW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	closePipe := func(f **os.File) error {
		if *f == nil {
			return nil
		}
		owned := *f
		*f = nil
		return owned.Close()
	}
	defer func() {
		for _, f := range []**os.File{&inR, &inW} {
			if e := closePipe(f); e != nil {
				t.Error("owned input pipe close", e)
			}
		}
	}()
	outR, outW, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for _, f := range []**os.File{&outR, &outW} {
			if e := closePipe(f); e != nil {
				t.Error("owned output pipe close", e)
			}
		}
	}()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPIDFDPollFixtureChild$")
	child.Env = append(os.Environ(), "ANV_PIDFD_OWNED_CHILD=1")
	child.Stdin, child.Stdout = inR, outW
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	joined := false
	defer func() {
		if !joined {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	inError, outError := closePipe(&inR), closePipe(&outW)
	if inError != nil || outError != nil {
		t.Fatal("parent child-pipe copies close")
	}
	ready := make([]byte, 6)
	if _, e := io.ReadFull(outR, ready); e != nil || string(ready) != "ready\n" {
		t.Fatal("owned child readiness", e)
	}
	fd, e := unix.PidfdOpen(child.Process.Pid, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if e := unix.Close(fd); e != nil {
			t.Error("owned pidfd close", e)
		}
	}()
	if !pidfdLive(fd) {
		t.Fatal("live owned child refused")
	}
	if e := closePipe(&inW); e != nil {
		t.Fatal(e)
	}
	e = child.Wait()
	joined = true
	if e != nil {
		t.Fatal("owned child normal completion", e)
	}
	if pidfdLive(fd) {
		t.Fatal("terminated owned child accepted")
	}
	var end [1]byte
	if n, e := outR.Read(end[:]); n != 0 || e != io.EOF {
		t.Fatal("owned child output EOF", n, e)
	}
	if ctx.Err() != nil {
		t.Fatal("fixture exceeded bound")
	}
}
