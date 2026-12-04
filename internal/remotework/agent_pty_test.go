package remotework

import (
	"bytes"
	"context"
	"errors"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeAgentTerminal struct {
	mu     sync.Mutex
	chunks [][]byte
	output bytes.Buffer
	raw    atomic.Bool
	finish atomic.Int32
	refuse bool
	reads  atomic.Int32
	onRead func(int32)
}

func (t *fakeAgentTerminal) Size() (uint16, uint16, error) { return 24, 80, nil }
func (t *fakeAgentTerminal) EnterRaw() error {
	if !t.raw.CompareAndSwap(false, true) {
		return Err
	}
	return nil
}
func (t *fakeAgentTerminal) Finish() error { t.finish.Add(1); return nil }
func (t *fakeAgentTerminal) Read(ctx context.Context, p []byte) (int, error) {
	if !t.raw.Load() {
		return 0, Err
	}
	t.mu.Lock()
	if len(t.chunks) > 0 {
		b := t.chunks[0]
		t.chunks = t.chunks[1:]
		t.mu.Unlock()
		if t.onRead != nil {
			t.onRead(t.reads.Add(1))
		}
		return copy(p, b), nil
	}
	t.mu.Unlock()
	<-ctx.Done()
	return 0, ctx.Err()
}
func (t *fakeAgentTerminal) Write(ctx context.Context, p []byte) (int, error) {
	if ctx.Err() != nil || !t.raw.Load() || t.refuse {
		return 0, Err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.output.Write(p)
}
func (t *fakeAgentTerminal) bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.output.Bytes()...)
}
func ptyInputs() (map[string][]byte, []string, []string) {
	f, c, a := agentInputs()
	a[0] = "/usr/local/libexec/anv-codex-agent-pty"
	return f, c, a
}

func TestRemoteAgentPTYOrderedDuplexAndNoInventedGuestStatus(t *testing.T) {
	var callbacks atomic.Int32
	term := &fakeAgentTerminal{chunks: [][]byte{[]byte("public keyboard input\n")}}
	endpoint := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
		var h agentPTYHello
		if frameRead(ch, agentHeaderLimit, &h) != nil || h.Kind != agentPTYProtocol || callbacks.Load() != 0 || h.Rows != 24 || h.Columns != 80 {
			return 1
		}
		if frameWrite(ch, agentHeaderLimit, agentPTYReadyFrame{agentPTYReady, h}) != nil {
			return 1
		}
		var req agentPTYRequest
		if frameRead(ch, requestLimit, &req) != nil || !validPTYRequest(req) || ptyRequestDigest(req) != h.Header.RequestSHA256 {
			return 1
		}
		auth, e := readAgentAuth(ch, h.Header)
		if e != nil {
			return 1
		}
		defer clear(auth.Token)
		if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "started", Nonce: req.Nonce, Sequence: 1}) != nil {
			return 1
		}
		var c agentPTYControl
		if readPTYControl(ch, &c) != nil || !validPTYControl(c, req.Nonce, 1) || string(c.Data) != "public keyboard input\n" {
			return 1
		}
		if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "output", Nonce: req.Nonce, Sequence: 2, Data: []byte("actual synthetic peer output\n")}) != nil || frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "ending", Nonce: req.Nonce, Sequence: 3}) != nil || realEOF(ch) != nil {
			return 1
		}
		result := agentPTYResult{Nonce: req.Nonce, RequestSHA256: h.Header.RequestSHA256, Files: map[string][]byte{"main.txt": []byte("after\n")}}
		if frameWrite(ch, resultLimit, agentPTYEvent{Kind: "result", Nonce: req.Nonce, Sequence: 4, Result: &result}) != nil {
			return 1
		}
		return 0
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	f, c, a := ptyInputs()
	r, e := RunAgentPTY(ctx, endpoint.name, endpoint.digest, "sha256:"+strings.Repeat("d", 64), f, c, a, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) {
		callbacks.Add(1)
		if !term.raw.Load() {
			return guard.LimitedProviderAuth{}, Err
		}
		return guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: []byte("sk-synthetic-only-provider-token")}, nil
	}, term)
	if e != nil || !r.Current() || r.GuestExitStatus != nil || string(r.Files["main.txt"]) != "after\n" || callbacks.Load() != 1 || term.finish.Load() != 0 || string(term.bytes()) != "actual synthetic peer output\n" {
		t.Fatal("ordered PTY result", e)
	}
	if term.Finish() != nil {
		t.Fatal("caller-owned finish")
	}
}

func TestRemoteAgentPTYRefusalsWithholdResult(t *testing.T) {
	for _, mode := range []string{"bad-ready", "token-split", "guest-status", "ssh-status", "trailing", "display-refusal", "detach", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			term := &fakeAgentTerminal{refuse: mode == "display-refusal"}
			if mode == "detach" {
				term.chunks = [][]byte{{16}, {17}}
			}
			x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
				var h agentPTYHello
				if frameRead(ch, agentHeaderLimit, &h) != nil {
					return 1
				}
				kind := agentPTYReady
				if mode == "bad-ready" {
					kind = agentReadyKind
				}
				if frameWrite(ch, agentHeaderLimit, agentPTYReadyFrame{kind, h}) != nil {
					return 1
				}
				var req agentPTYRequest
				if frameRead(ch, requestLimit, &req) != nil {
					return 1
				}
				auth, e := readAgentAuth(ch, h.Header)
				if e != nil {
					return 1
				}
				defer clear(auth.Token)
				if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "started", Nonce: req.Nonce, Sequence: 1}) != nil {
					return 1
				}
				if mode == "cancel" || mode == "detach" {
					var data [1]byte
					ch.Read(data[:])
					return 1
				}
				seq := uint64(2)
				if mode == "token-split" {
					for _, b := range [][]byte{[]byte("safe sk-synthetic-"), []byte("only-provider-token unsafe")} {
						if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "output", Nonce: req.Nonce, Sequence: seq, Data: b}) != nil {
							return 1
						}
						seq++
					}
					var data [1]byte
					ch.Read(data[:])
					return 1
				}
				if mode == "display-refusal" {
					_ = frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "output", Nonce: req.Nonce, Sequence: seq, Data: []byte("refused display")})
					var data [1]byte
					ch.Read(data[:])
					return 1
				}
				if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "ending", Nonce: req.Nonce, Sequence: seq}) != nil || realEOF(ch) != nil {
					return 1
				}
				seq++
				res := agentPTYResult{Nonce: req.Nonce, RequestSHA256: h.Header.RequestSHA256, Files: map[string][]byte{"main.txt": []byte("after\n")}}
				if mode == "guest-status" {
					zero := 0
					res.GuestExitStatus = &zero
				}
				if frameWrite(ch, resultLimit, agentPTYEvent{Kind: "result", Nonce: req.Nonce, Sequence: seq, Result: &res}) != nil {
					return 1
				}
				if mode == "trailing" {
					_, _ = ch.Write([]byte("extra"))
				}
				if mode == "ssh-status" {
					return 1
				}
				return 0
			})
			limit := 2 * time.Second
			if mode == "cancel" {
				limit = 80 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			f, c, a := ptyInputs()
			r, e := RunAgentPTY(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), f, c, a, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) {
				calls.Add(1)
				return guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: []byte("sk-synthetic-only-provider-token")}, nil
			}, term)
			if e == nil || r.Current() || r.Files != nil || r.GuestExitStatus != nil || term.finish.Load() != 0 {
				t.Fatal("PTY refusal became result", e)
			}
			if mode == "bad-ready" && calls.Load() != 0 {
				t.Fatal("early auth")
			}
			if bytes.Contains(term.bytes(), []byte("sk-synthetic-only-provider-token")) {
				t.Fatal("split literal token displayed")
			}
		})
	}
}

func TestRemoteAgentPTYClosedShapesAndStreamingLiteralFilter(t *testing.T) {
	f, c, a := ptyInputs()
	r := agentPTYRequest{agentPTYRequestKind, strings.Repeat("a", 32), strings.Repeat("b", 64), f, c, a, 24, 80}
	if !validPTYRequest(r) {
		t.Fatal("positive")
	}
	for _, mutate := range []func(*agentPTYRequest){func(r *agentPTYRequest) { r.Kind = agentRequestKind }, func(r *agentPTYRequest) { r.Rows = 0 }, func(r *agentPTYRequest) { r.Columns = 4097 }, func(r *agentPTYRequest) {
		r.Argv = append([]string{}, r.Argv...)
		r.Argv[0] = "/usr/local/libexec/anv-codex-agent"
	}, func(r *agentPTYRequest) {
		r.Argv = append([]string{}, r.Argv...)
		r.Argv[2] = "ANV_ONLINE_TTY_CAPABILITY"
	}} {
		copy := r
		mutate(&copy)
		if validPTYRequest(copy) {
			t.Fatal("foreign mode/shape accepted")
		}
	}
	for cut := 0; cut <= len("prefix sk-literal-only-key suffix"); cut++ {
		term := &fakeAgentTerminal{}
		term.EnterRaw()
		filter := ptyLiteralFilter{token: []byte("sk-literal-only-key")}
		data := []byte("prefix sk-literal-only-key suffix")
		e := filter.write(context.Background(), term, data[:cut], false)
		if e == nil {
			e = filter.write(context.Background(), term, data[cut:], false)
		}
		if !errors.Is(e, Err) || bytes.Contains(term.bytes(), filter.token) {
			t.Fatal("literal boundary", cut)
		}
	}
	var filter ptyDetachFilter
	if b, e := filter.feed([]byte{16}); e != nil || len(b) != 0 {
		t.Fatal("prefix")
	}
	if _, e := filter.feed([]byte{17}); e == nil {
		t.Fatal("detach forwarded")
	}
	if e := readPTYControl(bytes.NewReader(nil), &agentPTYControl{}); e != io.EOF {
		t.Fatal("genuine control EOF missing")
	}
	if e := readPTYControl(bytes.NewReader([]byte{0}), &agentPTYControl{}); e == nil || e == io.EOF {
		t.Fatal("partial control became normal EOF")
	}
}

func TestRemoteAgentPTYEndingBackpressureRefusesAndJoins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	blocked := make(chan struct{})
	term := &fakeAgentTerminal{}
	for n := 0; n < 300; n++ {
		term.chunks = append(term.chunks, bytes.Repeat([]byte{'x'}, agentPTYChunk))
	}
	// The pinned SSH channel's2MiB window admits95 complete framed chunks.
	// Reaching the next read latches before its write stalls on unconsumed input.
	term.onRead = func(n int32) {
		if n == 96 {
			close(blocked)
		}
	}
	endpoint := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
		var h agentPTYHello
		if frameRead(ch, agentHeaderLimit, &h) != nil || frameWrite(ch, agentHeaderLimit, agentPTYReadyFrame{agentPTYReady, h}) != nil {
			return 1
		}
		var req agentPTYRequest
		if frameRead(ch, requestLimit, &req) != nil {
			return 1
		}
		auth, e := readAgentAuth(ch, h.Header)
		if e != nil {
			return 1
		}
		defer clear(auth.Token)
		if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "started", Nonce: req.Nonce, Sequence: 1}) != nil {
			return 1
		}
		select {
		case <-blocked:
		case <-ctx.Done():
			return 1
		}
		time.Sleep(50 * time.Millisecond) // Let the latched write encounter exhausted window.
		// Intentionally do not read/replenish the channel input window.
		if frameWrite(ch, agentHeaderLimit, agentPTYEvent{Kind: "ending", Nonce: req.Nonce, Sequence: 2}) != nil {
			return 1
		}
		<-ctx.Done()
		return 1
	})
	f, c, a := ptyInputs()
	started := time.Now()
	result, e := RunAgentPTY(ctx, endpoint.name, endpoint.digest, "sha256:"+strings.Repeat("d", 64), f, c, a, agentPolicyFixture(), func() (guard.LimitedProviderAuth, error) {
		return guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: []byte("sk-synthetic-only-provider-token")}, nil
	}, term)
	elapsed := time.Since(started)
	if e == nil || result.Files != nil || result.Current() || ctx.Err() != nil || elapsed < agentPTYJoinLimit || elapsed > agentPTYJoinLimit+2*time.Second || term.finish.Load() != 0 {
		t.Fatal("ending join escaped bounded refusal", e, elapsed, ctx.Err())
	}
}
