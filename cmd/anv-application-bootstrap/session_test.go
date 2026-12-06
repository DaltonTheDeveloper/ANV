package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

type checkedInput struct {
	io.Reader
	closed atomic.Bool
	fail   bool
}

func (r *checkedInput) Close() error {
	r.closed.Store(true)
	if r.fail {
		return errors.New("controlled close refusal")
	}
	if closer, ok := r.Reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

func publicFixture() applicationapproval.BootstrapRequest {
	return applicationapproval.BootstrapRequest{Kind: applicationapproval.BootstrapKind, Version: 1, Nonce: strings.Repeat("a", 32), RequestSHA256: strings.Repeat("b", 64), Argv: []string{"/application", "--case", "A", "--challenge", strings.Repeat("c", 32)}, Names: []string{"APP_A"}, ExpiresUnix: time.Now().Add(2 * time.Minute).Unix()}
}
func selectedFixture(r applicationapproval.BootstrapRequest) applicationapproval.SelectedValues {
	return applicationapproval.SelectedValues{Kind: applicationapproval.SelectedKind, Version: 1, Nonce: r.Nonce, RequestSHA256: r.RequestSHA256, Entries: []applicationapproval.Entry{{Name: "APP_A", Value: []byte("synthetic\nmultiline=雪🙂\r\n")}}}
}
func framed(t *testing.T, value any, limit int) []byte {
	t.Helper()
	var b bytes.Buffer
	if applicationapproval.WriteFrame(&b, limit, value) != nil {
		t.Fatal("fixture frame")
	}
	return b.Bytes()
}
func hooksFor(input *checkedInput, calls *int) sessionHooks {
	return sessionHooks{now: time.Now, admit: func(applicationapproval.BootstrapRequest) error { return nil }, arm: func(time.Time) error { return nil }, execute: func(context.Context, []string, []string) error {
		*calls++
		if !input.closed.Load() {
			return errors.New("input not closed")
		}
		return nil
	}}
}

func TestBootstrapExactFramesEOFAndSelectedEnvironment(t *testing.T) {
	r := publicFixture()
	r.Names = []string{"APP_A", "APP_B"}
	s := selectedFixture(r)
	s.Entries = append(s.Entries, applicationapproval.Entry{Name: "APP_B", Value: []byte{}})
	wire := append(framed(t, r, applicationapproval.PublicLimit), framed(t, s, applicationapproval.SelectedLimit)...)
	input := &checkedInput{Reader: bytes.NewReader(wire)}
	calls := 0
	hooks := hooksFor(input, &calls)
	hooks.execute = func(ctx context.Context, argv, env []string) error {
		calls++
		if !input.closed.Load() || ctx.Err() != nil || len(argv) != len(r.Argv) || strings.Join(argv, "\x00") != strings.Join(r.Argv, "\x00") || len(env) != 3 || env[0] != applicationapproval.FixedPATH || env[1] != "APP_A="+string(s.Entries[0].Value) || env[2] != "APP_B=" {
			t.Fatal("exact environment/argv/EOF boundary changed")
		}
		return nil
	}
	t.Setenv("UNSELECTED_HOST_CANARY", "never-forwarded")
	var output bytes.Buffer
	if !serve(context.Background(), input, &output, hooks) || calls != 1 {
		t.Fatal("controlled parser positive refused")
	}
	if bytes.Contains(output.Bytes(), s.Entries[0].Value) || bytes.Contains(output.Bytes(), []byte("never-forwarded")) {
		t.Fatal("selected or ambient bytes rendered")
	}
	var ready applicationapproval.BootstrapReady
	var outcome applicationapproval.BootstrapOutcome
	if applicationapproval.ReadFrame(&output, applicationapproval.PublicLimit, &ready) != nil || !ready.Matches(r) || applicationapproval.ReadFrame(&output, applicationapproval.PublicLimit, &outcome) != nil || !outcome.Matches(r) || !outcome.Succeeded || applicationapproval.EOF(&output) != nil {
		t.Fatal("public bound ready/outcome protocol changed")
	}
}

func TestBootstrapInvalidPublicNeverReadyOrStart(t *testing.T) {
	for _, mode := range []string{"role", "entry", "alias", "loader", "expiry", "unknown", "duplicate", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			r := publicFixture()
			switch mode {
			case "role":
				r.Kind = "anv-online-work-1"
			case "entry":
				r.Argv[0] = "/bin/sh"
			case "alias":
				r.Names = []string{"APP_A", "app_a"}
			case "loader":
				r.Names = []string{"PATH"}
			case "expiry":
				r.ExpiresUnix = time.Now().Add(-time.Minute).Unix()
			}
			wire := framed(t, r, applicationapproval.PublicLimit)
			if mode == "unknown" || mode == "duplicate" {
				raw, _ := json.Marshal(r)
				extra := `"unknown":1,`
				if mode == "duplicate" {
					extra = `"kind":"hidden",`
				}
				raw = append(append([]byte{'{'}, []byte(extra)...), raw[1:]...)
				wire = make([]byte, 4)
				binary.BigEndian.PutUint32(wire, uint32(len(raw)))
				wire = append(wire, raw...)
			}
			if mode == "oversize" {
				wire = make([]byte, 4)
				binary.BigEndian.PutUint32(wire, applicationapproval.PublicLimit+1)
			}
			input := &checkedInput{Reader: bytes.NewReader(wire)}
			calls, admitted := 0, 0
			hooks := hooksFor(input, &calls)
			hooks.admit = func(applicationapproval.BootstrapRequest) error { admitted++; return nil }
			var output bytes.Buffer
			if serve(context.Background(), input, &output, hooks) || calls != 0 || admitted != 0 || output.Len() != 0 || !input.closed.Load() {
				t.Fatal("invalid public frame gained Ready or execution")
			}
		})
	}
}

func TestBootstrapInvalidSelectedAndTrailingDataNeverStart(t *testing.T) {
	for _, mode := range []string{"role", "nonce", "missing", "extra", "wrong-name", "null", "nul", "utf8", "oversize", "truncated", "trailing-byte", "trailing-frame", "input-close"} {
		t.Run(mode, func(t *testing.T) {
			r := publicFixture()
			s := selectedFixture(r)
			switch mode {
			case "role":
				s.Kind = "anv-online-auth-1"
			case "nonce":
				s.Nonce = strings.Repeat("f", 32)
			case "missing":
				s.Entries = nil
			case "extra":
				s.Entries = append(s.Entries, applicationapproval.Entry{Name: "APP_B", Value: []byte("unselected")})
			case "wrong-name":
				s.Entries[0].Name = "app_a"
			case "null":
				s.Entries[0].Value = nil
			case "nul":
				s.Entries[0].Value = []byte{'x', 0}
			case "utf8":
				s.Entries[0].Value = []byte{255}
			case "oversize":
				s.Entries[0].Value = bytes.Repeat([]byte{'x'}, applicationapproval.ValueLimit+1)
			}
			selected := framed(t, s, applicationapproval.SelectedLimit)
			if mode == "truncated" {
				selected = selected[:len(selected)-1]
			}
			if mode == "trailing-byte" {
				selected = append(selected, 0)
			}
			if mode == "trailing-frame" {
				selected = append(selected, framed(t, s, applicationapproval.SelectedLimit)...)
			}
			wire := append(framed(t, r, applicationapproval.PublicLimit), selected...)
			input := &checkedInput{Reader: bytes.NewReader(wire), fail: mode == "input-close"}
			calls := 0
			var output bytes.Buffer
			if serve(context.Background(), input, &output, hooksFor(input, &calls)) || calls != 0 || !input.closed.Load() {
				t.Fatal("bad selected intake reached Start")
			}
			var ready applicationapproval.BootstrapReady
			var outcome applicationapproval.BootstrapOutcome
			if applicationapproval.ReadFrame(&output, applicationapproval.PublicLimit, &ready) != nil || !ready.Matches(r) || applicationapproval.ReadFrame(&output, applicationapproval.PublicLimit, &outcome) != nil || !outcome.Matches(r) || outcome.Succeeded {
				t.Fatal("failed intake returned positive/public mismatch")
			}
		})
	}
}

func TestBootstrapDoesNotStartUntilRealPipeEOF(t *testing.T) {
	r := publicFixture()
	s := selectedFixture(r)
	reader, writer := io.Pipe()
	outReader, outWriter := io.Pipe()
	t.Cleanup(func() { reader.Close(); writer.Close(); outReader.Close(); outWriter.Close() })
	input := &checkedInput{Reader: reader}
	calls := 0
	started := make(chan struct{})
	hooks := hooksFor(input, &calls)
	hooks.execute = func(context.Context, []string, []string) error {
		if !input.closed.Load() {
			t.Error("input close missing")
		}
		close(started)
		return nil
	}
	done := make(chan bool, 1)
	go func() { done <- serve(context.Background(), input, outWriter, hooks); outWriter.Close() }()
	written := make(chan struct{})
	go func() {
		defer close(written)
		writer.Write(append(framed(t, r, applicationapproval.PublicLimit), framed(t, s, applicationapproval.SelectedLimit)...))
	}()
	var ready applicationapproval.BootstrapReady
	if applicationapproval.ReadFrame(outReader, applicationapproval.PublicLimit, &ready) != nil || !ready.Matches(r) {
		t.Fatal("real pipe Ready")
	}
	<-written
	select {
	case <-started:
		t.Fatal("Start before real EOF")
	case <-time.After(20 * time.Millisecond):
	}
	writer.Close()
	var outcome applicationapproval.BootstrapOutcome
	if applicationapproval.ReadFrame(outReader, applicationapproval.PublicLimit, &outcome) != nil || !outcome.Succeeded {
		t.Fatal("EOF control outcome")
	}
	if !<-done {
		t.Fatal("EOF control refused")
	}
}

type boundedOutput struct {
	bytes.Buffer
	remaining int
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, io.ErrClosedPipe
	}
	w.remaining -= len(p)
	return w.Buffer.Write(p)
}

func TestBootstrapOutputAndExpiryFailuresDoNotGrantSuccess(t *testing.T) {
	r := publicFixture()
	s := selectedFixture(r)
	wire := append(framed(t, r, applicationapproval.PublicLimit), framed(t, s, applicationapproval.SelectedLimit)...)
	for _, mode := range []string{"ready-output", "outcome-output", "admission", "watchdog", "expired-before-start", "application-exit"} {
		t.Run(mode, func(t *testing.T) {
			input := &checkedInput{Reader: bytes.NewReader(wire)}
			calls := 0
			hooks := hooksFor(input, &calls)
			remaining := applicationapproval.PublicLimit
			switch mode {
			case "ready-output":
				remaining = 0
			case "outcome-output":
				remaining = len(framed(t, applicationapproval.BootstrapReady{Kind: applicationapproval.BootstrapReadyKind, Version: 1, Nonce: r.Nonce, RequestSHA256: r.RequestSHA256}, applicationapproval.PublicLimit))
			case "admission":
				hooks.admit = func(applicationapproval.BootstrapRequest) error { return errors.New("controlled") }
			case "watchdog":
				hooks.arm = func(time.Time) error { return errors.New("controlled") }
			case "expired-before-start":
				nowCalls := 0
				hooks.now = func() time.Time {
					nowCalls++
					if nowCalls > 2 {
						return time.Unix(r.ExpiresUnix, 0)
					}
					return time.Now()
				}
			case "application-exit":
				hooks.execute = func(context.Context, []string, []string) error {
					calls++
					return errors.New("private failure body must not be rendered")
				}
			}
			output := &boundedOutput{remaining: remaining}
			if serve(context.Background(), input, output, hooks) || !input.closed.Load() {
				t.Fatal("failure granted completion")
			}
			expected := 0
			if mode == "outcome-output" || mode == "application-exit" {
				expected = 1
			}
			if calls != expected {
				t.Fatal("unexpected child Start")
			}
			if bytes.Contains(output.Bytes(), []byte("private failure")) {
				t.Fatal("raw error rendered")
			}
		})
	}
}
