package trustedapplication

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
	"golang.org/x/crypto/ssh"
)

type fakeApplication struct {
	request aa.BootstrapRequest
	run     func(aa.SelectedValues) (bool, error)
	closed  bool
}

func (f *fakeApplication) Bootstrap() aa.BootstrapRequest                           { return f.request }
func (f *fakeApplication) Current(ctx context.Context) bool                         { return ctx.Err() == nil && !f.closed }
func (f *fakeApplication) Run(_ context.Context, v aa.SelectedValues) (bool, error) { return f.run(v) }
func (f *fakeApplication) Close() error                                             { f.closed = true; return nil }

type appFixture struct {
	root                         *os.Root
	raw, sig                     []byte
	keyPath, profile, profileSHA string
	config                       WorkerConfig
	binding                      aa.WorkerBinding
	host                         ssh.Signer
	listener                     net.Listener
	peer                         func(ssh.Channel) uint32
}

func applicationFixture(t *testing.T) *appFixture {
	t.Helper()
	base := t.TempDir()
	os.Chmod(base, 0700)
	owner := filepath.Join(base, "owner")
	securefs.MkdirPrivate(owner)
	root, e := vault.PrivateRoot(owner)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	if vault.InitOwner(root) != nil {
		t.Fatal("owner")
	}
	key := make([]byte, 32)
	rand.Read(key)
	if _, e = vault.Import(root, key, []byte("APP_A=selected-synthetic\nAPP_B=unselected-synthetic\n")); e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(owner, "unlock.key")
	fixtureWrite(t, keyPath, key)
	clear(key)
	pub, _ := os.ReadFile(filepath.Join(owner, "owner.pub"))
	binding := aa.WorkerBinding{Machine: strings.Repeat("1", 32), Boot: "12345678-1234-1234-1234-123456789abc", Architecture: "amd64", WorkerSHA256: strings.Repeat("c", 64), ConfigSHA256: strings.Repeat("d", 64)}
	state := filepath.Join(base, "worker")
	securefs.MkdirPrivate(state)
	config := WorkerConfig{WorkerKind, "docker", "sha256:" + strings.Repeat("e", 64), strings.Repeat("f", 64), state, pub, []string{"APP_A", "APP_B"}}
	_, hostkey, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostkey)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	transport := filepath.Join(owner, "transport.key")
	if _, e := Keygen(transport); e != nil {
		t.Fatal(e)
	}
	keyRaw, _, _ := privateRead(transport, 1024)
	profile := filepath.Join(owner, "profile.json")
	p := Profile{profileKind, listener.Addr().String(), "appworker", base64.StdEncoding.EncodeToString(host.PublicKey().Marshal()), transport, aa.Hash(keyRaw), Target{binding, "docker", config.Image, config.ManifestSHA256, aa.Hash(pub), config.DataKeys}}
	pr, _ := json.Marshal(p)
	fixtureWrite(t, profile, pr)
	profileSHA := aa.Hash(pr)
	b, e := vault.ApplicationBinding(root)
	if e != nil {
		t.Fatal(e)
	}
	plan := aa.Plan{Kind: aa.PlanKind, Version: 1, Root: b, WorkerProfileSHA256: profileSHA, Worker: binding, Backend: "docker", Image: config.Image, ManifestSHA256: config.ManifestSHA256, Profile: aa.Profile, Argv: []string{aa.ApplicationPath, "--public"}, Keys: []string{"APP_A"}, Network: "none", Input: "none", Output: "discard", Artifacts: "none", ExpiresUnix: time.Now().Add(30 * time.Second).Unix(), Nonce: strings.Repeat("2", 64)}
	raw, _ := json.Marshal(plan)
	sig, e := vault.SignApplication(root, raw, aa.Hash(raw))
	if e != nil {
		t.Fatal(e)
	}
	return &appFixture{root, raw, sig, keyPath, profile, profileSHA, config, binding, host, listener, nil}
}
func (f *appFixture) verified(t *testing.T) aa.Verified {
	t.Helper()
	v, e := aa.Verify(aa.Proof{Plan: f.raw, Signature: f.sig, Authority: f.config.Authority}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func (f *appFixture) server(t *testing.T, ops applicationOperations, mutate func(ready) ready) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		conn, e := f.listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		cfg := &ssh.ServerConfig{NoClientAuth: true}
		cfg.AddHostKey(f.host)
		server, channels, requests, e := ssh.NewServerConn(conn, cfg)
		if e != nil {
			done <- e
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for ch := range channels {
			if ch.ChannelType() != "session" {
				ch.Reject(ssh.UnknownChannelType, "refused")
				continue
			}
			channel, reqs, e := ch.Accept()
			if e != nil {
				done <- e
				return
			}
			for req := range reqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var command struct{ Command string }
				if ssh.Unmarshal(req.Payload, &command) != nil || command.Command != WorkerCommand {
					req.Reply(false, nil)
					done <- Err
					channel.Close()
					return
				}
				req.Reply(true, nil)
				if f.peer != nil {
					status := f.peer(channel)
					channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
					channel.Close()
					done <- nil
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				var out io.Writer = channel
				if mutate != nil {
					out = &readyMutationWriter{channel: channel, mutate: mutate}
				}
				e = serveUsing(ctx, f.config, f.binding, func() bool { return true }, channel, out, ops)
				cancel()
				status := uint32(0)
				if e != nil {
					status = 1
					channel.Stderr().Write(WorkerFailureRecord(e))
				}
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				channel.Close()
				done <- e
				return
			}
		}
		done <- Err
	}()
	return done
}

// Only used with one public Ready frame; no values cross this writer.
type readyMutationWriter struct {
	channel ssh.Channel
	mutate  func(ready) ready
	buffer  []byte
}

func (w *readyMutationWriter) Close() error { return w.channel.Close() }
func (w *readyMutationWriter) Write(p []byte) (int, error) {
	w.buffer = append(w.buffer, p...)
	if len(w.buffer) < 4 {
		return len(p), nil
	}
	n := int(w.buffer[0])<<24 | int(w.buffer[1])<<16 | int(w.buffer[2])<<8 | int(w.buffer[3])
	if len(w.buffer) < n+4 {
		return len(p), nil
	}
	var r ready
	if aa.Canonical(w.buffer[4:], &r) != nil {
		return 0, Err
	}
	r = w.mutate(r)
	if aa.WriteFrame(w.channel, aa.PublicLimit, r) != nil {
		return 0, Err
	}
	w.buffer = nil
	return len(p), nil
}

func TestApplicationSameConnectionLazySelectedOnly(t *testing.T) {
	for _, succeeded := range []bool{true, false} {
		t.Run(map[bool]string{true: "success", false: "checked-false"}[succeeded], func(t *testing.T) {
			f := applicationFixture(t)
			var calls atomic.Int32
			done := f.server(t, applicationOperations{func(ctx context.Context, state string, v aa.Verified, nonce string) (guard.ApplicationSession, error) {
				r, _ := aa.Bootstrap(v, nonce)
				return &fakeApplication{request: r, run: func(values aa.SelectedValues) (bool, error) {
					calls.Add(1)
					if len(values.Entries) != 1 || values.Entries[0].Name != "APP_A" || string(values.Entries[0].Value) != "selected-synthetic" {
						return false, Err
					}
					return succeeded, nil
				}}, nil
			}}, nil)
			a, e := vault.ReserveApplication(f.root, f.raw, f.sig)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, e := Run(ctx, f.profile, f.profileSHA, a, f.keyPath)
			if e != nil || out.Succeeded() != succeeded || !out.Current() || calls.Load() != 1 {
				t.Fatal("checked result", e, calls.Load())
			}
			if <-done != nil {
				t.Fatal("server")
			}
			if _, e = Run(ctx, f.profile, f.profileSHA, a, f.keyPath); e == nil {
				t.Fatal("attempt replay")
			}
		})
	}
}
func TestApplicationReadyRefusalNeverResolves(t *testing.T) {
	for _, mode := range []string{"prepare-refusal", "wrong-ready"} {
		t.Run(mode, func(t *testing.T) {
			f := applicationFixture(t)
			var mutate func(ready) ready
			var mutated atomic.Bool
			if mode == "wrong-ready" {
				mutate = func(r ready) ready { mutated.Store(true); r.Nonce = strings.Repeat("9", 32); return r }
			}
			done := f.server(t, applicationOperations{func(ctx context.Context, state string, v aa.Verified, nonce string) (guard.ApplicationSession, error) {
				if mode == "prepare-refusal" {
					return nil, Err
				}
				r, _ := aa.Bootstrap(v, nonce)
				return &fakeApplication{request: r, run: func(aa.SelectedValues) (bool, error) { return false, Err }}, nil
			}}, mutate)
			var resolves atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, e := runUsing(ctx, f.profile, f.profileSHA, f.verified(t), func() bool { return true }, func(aa.BootstrapRequest) (aa.SelectedValues, error) { resolves.Add(1); return aa.SelectedValues{}, Err }, nil)
			if e == nil || resolves.Load() != 0 {
				t.Fatal("resolved before exact Ready")
			}
			if mode == "wrong-ready" && !mutated.Load() {
				t.Fatal("wrong Ready not exercised")
			}
			<-done
		})
	}
}
func TestApplicationWorkerSixteenWayReservation(t *testing.T) {
	f := applicationFixture(t)
	v := f.verified(t)
	var wg sync.WaitGroup
	var count atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := reserveWorker(f.config, v)
			if e == nil {
				if !r.current() {
					t.Error("receipt current")
				}
				count.Add(1)
				r.Close()
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal("replay", count.Load())
	}
}

func fixtureWrite(t *testing.T, name string, raw []byte) {
	t.Helper()
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("fixture create")
	}
	n, we := f.Write(raw)
	ce := f.Close()
	if we != nil || n != len(raw) || ce != nil {
		t.Fatal("fixture write")
	}
}

func TestApplicationCompleteSelectedEOFBeforeRun(t *testing.T) {
	for _, mode := range []string{"extra-byte", "partial-frame"} {
		t.Run(mode, func(t *testing.T) {
			f := applicationFixture(t)
			v := f.verified(t)
			nonce := strings.Repeat("3", 32)
			h := hello{protocolKind, 1, nonce, v.RequestSHA256(), v.Receipt(), f.binding, v.Proof()}
			reader, writer := io.Pipe()
			outReader, outWriter := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			defer outReader.Close()
			defer outWriter.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			var calls atomic.Int32
			done := make(chan error, 1)
			go func() {
				defer outWriter.Close()
				done <- serveUsing(ctx, f.config, f.binding, func() bool { return true }, reader, outWriter, applicationOperations{func(_ context.Context, _ string, v aa.Verified, nonce string) (guard.ApplicationSession, error) {
					r, _ := aa.Bootstrap(v, nonce)
					return &fakeApplication{request: r, run: func(aa.SelectedValues) (bool, error) { calls.Add(1); return true, nil }}, nil
				}})
			}()
			if aa.WriteFrame(writer, aa.PublicLimit, h) != nil {
				t.Fatal("hello")
			}
			var receipt ready
			if aa.ReadFrame(outReader, aa.PublicLimit, &receipt) != nil {
				t.Fatal("Ready")
			}
			if mode == "extra-byte" {
				values, _ := aa.Select(receipt.Bootstrap, map[string]string{"APP_A": "synthetic"})
				if aa.WriteFrame(writer, aa.SelectedLimit, values) != nil {
					t.Fatal("selected")
				}
				values.Clear()
				writer.Write([]byte{1})
			} else {
				writer.Write([]byte{0, 0, 0})
			}
			writer.Close()
			if <-done == nil || calls.Load() != 0 {
				t.Fatal("partial or trailing data started application")
			}
		})
	}
}

func TestApplicationBlockedReadyCancellationJoins(t *testing.T) {
	f := applicationFixture(t)
	v := f.verified(t)
	nonce := strings.Repeat("3", 32)
	h := hello{protocolKind, 1, nonce, v.RequestSHA256(), v.Receipt(), f.binding, v.Proof()}
	reader, writer := io.Pipe()
	outReader, outWriter := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	defer outReader.Close()
	defer outWriter.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	admitted := make(chan struct{})
	done := make(chan error, 1)
	var calls atomic.Int32
	go func() {
		done <- serveUsing(ctx, f.config, f.binding, func() bool { return true }, reader, outWriter, applicationOperations{func(_ context.Context, _ string, v aa.Verified, nonce string) (guard.ApplicationSession, error) {
			r, _ := aa.Bootstrap(v, nonce)
			close(admitted)
			return &fakeApplication{request: r, run: func(aa.SelectedValues) (bool, error) { calls.Add(1); return true, nil }}, nil
		}})
	}()
	if aa.WriteFrame(writer, aa.PublicLimit, h) != nil {
		t.Fatal("hello")
	}
	<-admitted
	cancel()
	select {
	case e := <-done:
		if e == nil || calls.Load() != 0 {
			t.Fatal("cancel granted result")
		}
	case <-time.After(time.Second):
		t.Fatal("owned blocked Ready write not joined")
	}
}
