package remotework

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/crypto/ssh"
)

func privateFixture(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "owner")
	if securefs.MkdirPrivate(p) != nil {
		t.Fatal("private fixture")
	}
	return p
}
func fixtureWrite(t *testing.T, p string, b []byte) {
	t.Helper()
	f, e := securefs.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal("fixture open")
	}
	n, e := f.Write(b)
	ce := f.Close()
	if n != len(b) || e != nil || ce != nil {
		t.Fatal("fixture write")
	}
}

type onlyReader struct{ io.Reader }
type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestRemoteCanonicalFramesAndCaptureBounds(t *testing.T) {
	const requiredCaptureLimit = 16 << 20
	if outputLimit != requiredCaptureLimit {
		t.Fatal("reviewed capture budget changed")
	}
	value := header{protocol, strings.Repeat("a", 32), "docker", "sha256:" + strings.Repeat("b", 64), "", workerBinding{}}
	var good bytes.Buffer
	if frameWrite(&good, headerLimit, value) != nil {
		t.Fatal("frame positive")
	}
	var decoded header
	if frameRead(bytes.NewReader(good.Bytes()), headerLimit, &decoded) != nil || decoded != value {
		t.Fatal("frame differs")
	}
	for _, raw := range [][]byte{nil, good.Bytes()[:3], good.Bytes()[:good.Len()-1], {0, 0, 16, 1}} {
		if frameRead(bytes.NewReader(raw), headerLimit, &decoded) == nil {
			t.Fatal("truncated/oversize frame admitted")
		}
	}
	for _, raw := range []string{`{"kind":"x","kind":"y"}`, `{"unknown":1}`, ` {"kind":"x"}`} {
		var h header
		if canonical([]byte(raw), &h) == nil {
			t.Fatal("noncanonical object")
		}
	}
	if frameWrite(shortWriter{}, headerLimit, value) == nil || realEOF(bytes.NewReader([]byte{1})) == nil {
		t.Fatal("short write/trailing byte")
	}
	var captured cappedOutput
	if _, ok := any(&captured).(io.ReaderFrom); ok {
		t.Fatal("promoted ReaderFrom bypass")
	}
	source := onlyReader{io.LimitReader(zeroReader{}, outputLimit+1)}
	n, e := io.Copy(&captured, source)
	if e == nil || n > outputLimit || captured.Len() > outputLimit {
		t.Fatal("copy bypassed capture limit")
	}
	if _, e := captured.Write(make([]byte, outputLimit-captured.Len())); e != nil {
		t.Fatal("exact limit positive")
	}
	if _, e := captured.Write([]byte{1}); e == nil {
		t.Fatal("over limit accepted")
	}
	for _, r := range []request{{strings.Repeat("a", 32), map[string][]byte{"../escape": []byte("public\n")}, []string{"../escape"}, []string{"/bin/sleep", "0"}}, {strings.Repeat("a", 32), map[string][]byte{"main.txt": []byte("public\n")}, []string{"main.txt"}, []string{"relative"}}} {
		if validRequest(r) {
			t.Fatal("unsafe request")
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type endpoint struct {
	profile      Profile
	name, digest string
	calls        atomic.Int32
}

func fakeEndpoint(t *testing.T, fn func(ssh.Channel, Profile) uint32) *endpoint {
	t.Helper()
	base := privateFixture(t)
	key := filepath.Join(base, "transport.key")
	public, e := Keygen(key)
	if e != nil {
		t.Fatal("keygen")
	}
	clientKey, _, _, _, e := ssh.ParseAuthorizedKey([]byte(public))
	if e != nil {
		t.Fatal("public key")
	}
	_, hostPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	host, e := ssh.NewSignerFromKey(hostPrivate)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	rawKey, e := os.ReadFile(key)
	if e != nil {
		t.Fatal(e)
	}
	x := &endpoint{profile: Profile{profileKind, listener.Addr().String(), "anvworker", base64.StdEncoding.EncodeToString(host.PublicKey().Marshal()), key, hash(rawKey), strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", "amd64", strings.Repeat("b", 64), strings.Repeat("c", 64), "docker"}, name: filepath.Join(base, "profile.json")}
	raw, _ := json.Marshal(x.profile)
	x.digest = hash(raw)
	fixtureWrite(t, x.name, raw)
	config := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, p ssh.PublicKey) (*ssh.Permissions, error) {
		if metadata.User() != "anvworker" || !bytes.Equal(p.Marshal(), clientKey.Marshal()) {
			return nil, Err
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		connection, channels, requests, e := ssh.NewServerConn(c, config)
		if e != nil {
			return
		}
		defer connection.Close()
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			if incoming.ChannelType() != "session" {
				incoming.Reject(ssh.UnknownChannelType, "refused")
				continue
			}
			channel, requests, e := incoming.Accept()
			if e != nil {
				return
			}
			for r := range requests {
				var command struct{ Command string }
				if r.Type != "exec" || ssh.Unmarshal(r.Payload, &command) != nil || command.Command != WorkerCommand {
					r.Reply(false, nil)
					continue
				}
				x.calls.Add(1)
				r.Reply(true, nil)
				code := fn(channel, x.profile)
				if code != 256 {
					channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
				}
				channel.Close()
				return
			}
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("SSH fixture did not finish")
		}
	})
	return x
}

func receipt(h header, p Profile) ready {
	return ready{h, p.Machine, p.Boot, p.Architecture, p.WorkerSHA256, p.ConfigSHA256}
}

func TestRemotePinnedSSHAndOrderedFiniteResult(t *testing.T) {
	x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
		var h header
		if frameRead(ch, headerLimit, &h) != nil || h.Kind != protocol {
			return 1
		}
		if frameWrite(ch, headerLimit, receipt(h, p)) != nil {
			return 1
		}
		var r request
		if frameRead(ch, requestLimit, &r) != nil || realEOF(ch) != nil || r.Nonce != h.Nonce || !validRequest(r) {
			return 1
		}
		if frameWrite(ch, resultLimit, Result{r.Nonce, map[string][]byte{"main.txt": []byte("edited public\n")}, []byte("untrusted output\n"), []byte("untrusted diagnostic\n"), 0, requestDigest(r)}) != nil {
			return 1
		}
		return 0
	})
	r, e := Run(context.Background(), x.name, x.digest, "sha256:"+strings.Repeat("d", 64), map[string][]byte{"main.txt": []byte("public\n")}, []string{"main.txt", "new.txt"}, []string{"/bin/sleep", "0"})
	if e != nil || string(r.Files["main.txt"]) != "edited public\n" || !r.Current() || x.calls.Load() != 1 {
		t.Fatal("finite SSH result positive", e)
	}
	// Content and same-name identity changes after output cannot grant a patch.
	if os.Rename(x.name, x.name+"-retained") != nil {
		t.Fatal("profile replacement fixture")
	}
	raw, _ := json.Marshal(x.profile)
	fixtureWrite(t, x.name, raw)
	if r.Current() {
		t.Fatal("replacement profile retained completion binding")
	}
}

func TestRemoteSSHRefusalsWithholdPayloadAndResult(t *testing.T) {
	for _, mode := range []string{"wrong-host", "wrong-client", "wrong-ready", "wrong-ready-config", "wrong-nonce", "wrong-request", "bad-path", "terminal-status", "trailing", "missing-result", "truncated-result", "missing-status", "ssh-stderr", "ssh-exit", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var payload atomic.Bool
			started := make(chan struct{})
			releaseCancel := make(chan struct{})
			t.Cleanup(func() {
				select {
				case <-releaseCancel:
				default:
					close(releaseCancel)
				}
			})
			x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
				var h header
				if frameRead(ch, headerLimit, &h) != nil {
					return 1
				}
				rdy := receipt(h, p)
				if mode == "wrong-ready" {
					rdy.Boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
				}
				if mode == "wrong-ready-config" {
					rdy.ConfigSHA256 = strings.Repeat("0", 64)
				}
				if frameWrite(ch, headerLimit, rdy) != nil {
					return 1
				}
				close(started)
				if mode == "ssh-stderr" {
					ch.Stderr().Write([]byte("synthetic unexpected SSH diagnostic\n"))
					return 1
				}
				var req request
				if frameRead(ch, requestLimit, &req) != nil {
					return 1
				}
				payload.Store(true)
				if realEOF(ch) != nil {
					return 1
				}
				if mode == "cancel" {
					<-releaseCancel
					return 1
				}
				r := Result{req.Nonce, map[string][]byte{"main.txt": []byte("edited\n")}, nil, nil, 0, requestDigest(req)}
				if mode == "wrong-nonce" {
					r.Nonce = strings.Repeat("0", 32)
				}
				if mode == "wrong-request" {
					r.RequestSHA256 = strings.Repeat("0", 64)
				}
				if mode == "bad-path" {
					r.Files = map[string][]byte{"escape.txt": []byte("bad\n")}
				}
				if mode == "terminal-status" {
					r.ExitCode = 125
				}
				if mode == "missing-result" {
					return 0
				}
				if mode == "truncated-result" {
					var partial bytes.Buffer
					frameWrite(&partial, resultLimit, r)
					ch.Write(partial.Bytes()[:partial.Len()-1])
					return 0
				}
				frameWrite(ch, resultLimit, r)
				if mode == "trailing" {
					ch.Write([]byte{1})
				}
				if mode == "ssh-exit" {
					return 1
				}
				if mode == "missing-status" {
					return 256
				}
				return 0
			})
			if mode == "wrong-host" {
				_, private, _ := ed25519.GenerateKey(rand.Reader)
				signer, _ := ssh.NewSignerFromKey(private)
				x.profile.HostKey = base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
				raw, _ := json.Marshal(x.profile)
				if os.Remove(x.name) != nil {
					t.Fatal("profile fixture")
				}
				fixtureWrite(t, x.name, raw)
				x.digest = hash(raw)
			}
			if mode == "wrong-client" {
				replacement := filepath.Join(filepath.Dir(x.name), "other.key")
				if _, e := Keygen(replacement); e != nil {
					t.Fatal(e)
				}
				x.profile.KeyPath = replacement
				rawKey, _ := os.ReadFile(replacement)
				x.profile.KeySHA256 = hash(rawKey)
				raw, _ := json.Marshal(x.profile)
				if os.Remove(x.name) != nil {
					t.Fatal("profile fixture")
				}
				fixtureWrite(t, x.name, raw)
				x.digest = hash(raw)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				r, e := Run(ctx, x.name, x.digest, "sha256:"+strings.Repeat("d", 64), map[string][]byte{"main.txt": []byte("public\n")}, []string{"main.txt"}, []string{"/bin/sleep", "0"})
				if r.Files != nil || r.Current() {
					done <- io.ErrUnexpectedEOF
					return
				}
				done <- e
			}()
			if mode == "cancel" {
				select {
				case <-started:
					cancel()
				case <-time.After(3 * time.Second):
					t.Fatal("ready deadline")
				}
			}
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("unsafe remote result accepted")
				}
				if mode == "cancel" {
					close(releaseCancel)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("refusal blocked")
			}
			if (mode == "wrong-host" || mode == "wrong-client" || mode == "wrong-ready" || mode == "wrong-ready-config") && payload.Load() {
				t.Fatal("project payload sent before identity was accepted")
			}
		})
	}
}

func TestRemoteTransportKeyDomainAndSourceFreeCheck(t *testing.T) {
	base := privateFixture(t)
	name := filepath.Join(base, "key")
	public, e := Keygen(name)
	if e != nil || !strings.HasPrefix(public, "ssh-ed25519 ") {
		t.Fatal("transport key positive")
	}
	before, _ := os.ReadFile(name)
	if _, e := Keygen(name); e == nil {
		t.Fatal("key overwritten")
	}
	after, _ := os.ReadFile(name)
	if !bytes.Equal(before, after) {
		t.Fatal("key changed on refusal")
	}
	x := fakeEndpoint(t, func(ch ssh.Channel, p Profile) uint32 {
		var h header
		if frameRead(ch, headerLimit, &h) != nil || frameWrite(ch, headerLimit, receipt(h, p)) != nil || realEOF(ch) != nil {
			return 1
		}
		return 0
	})
	if _, e := Run(context.Background(), x.name, x.digest, "sha256:"+strings.Repeat("d", 64), nil, nil, nil); e != nil {
		t.Fatal("source-free positive", e)
	}
	// A raw vault-key-shaped file never becomes transport authentication.
	if os.Remove(x.profile.KeyPath) != nil {
		t.Fatal("key fixture")
	}
	fixtureWrite(t, x.profile.KeyPath, bytes.Repeat([]byte{7}, 32))
	x.profile.KeySHA256 = hash(bytes.Repeat([]byte{7}, 32))
	raw, _ := json.Marshal(x.profile)
	if os.Remove(x.name) != nil {
		t.Fatal("profile fixture")
	}
	fixtureWrite(t, x.name, raw)
	bound, e := loadProfile(x.name, hash(raw))
	if e != nil {
		t.Fatal("profile shape positive")
	}
	if _, e := bound.signer(); e == nil {
		t.Fatal("project key shape accepted for SSH")
	}
}
