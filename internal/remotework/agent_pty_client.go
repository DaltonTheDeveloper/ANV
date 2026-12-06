package remotework

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
	"net"
	"sync"
	"time"
)

// RunAgentPTY never requests an SSH PTY. The only terminal is the worker-owned
// guarded guest path; caller owns Finish after this method has joined all IO.
func RunAgentPTY(parent context.Context, name, expected, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error), terminal AgentTerminal) (completed CompletedPTY, err error) {
	if parent == nil || contextOK(parent) != nil || terminal == nil || readAuth == nil || !imageString(image) || guard.ValidateOnlinePolicy(policy) != nil {
		return completed, Err
	}
	rows, cols, e := terminal.Size()
	if e != nil || !ptyGeometry(rows, cols) {
		return completed, Err
	}
	var entropy [16]byte
	if _, e = rand.Read(entropy[:]); e != nil {
		return completed, Err
	}
	nonce := hex.EncodeToString(entropy[:])
	stage := "preflight"
	defer func() {
		if parent.Err() != nil {
			err = Err
		}
		if err != nil {
			completed = CompletedPTY{}
			err = &AgentPTYRefusal{nonce, stage}
		}
	}()
	owned := ownedAgentRequest(nonce, files, candidates, argv, agentPolicyHash(policy))
	req := agentPTYRequest{agentPTYRequestKind, nonce, owned.PolicySHA256, owned.Files, owned.Candidates, owned.Argv, rows, cols}
	if !validPTYRequest(req) {
		return completed, Err
	}
	stage = "pinned-ssh"
	b, e := loadProfile(name, expected)
	if e != nil || b.profile.Backend != "docker" {
		return completed, Err
	}
	signer, e := b.signer()
	if e != nil || !agentTransportMaterialAbsent(b, owned) {
		return completed, Err
	}
	ctx, cancel := context.WithTimeout(parent, sessionLimit)
	defer cancel()
	deadline, _ := ctx.Deadline()
	conn, e := (&net.Dialer{Timeout: handshakeLimit}).DialContext(ctx, "tcp", b.profile.Address)
	if e != nil {
		return completed, Err
	}
	defer conn.Close()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); conn.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
		if ctx.Err() != nil {
			completed = CompletedPTY{}
			err = Err
		}
	}()
	end := time.Now().Add(handshakeLimit)
	if deadline.Before(end) {
		end = deadline
	}
	if conn.SetDeadline(end) != nil {
		return completed, Err
	}
	pinned, _ := base64.StdEncoding.DecodeString(b.profile.HostKey)
	config := &ssh.ClientConfig{User: b.profile.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !bytes.Equal(key.Marshal(), pinned) {
			return Err
		}
		return nil
	}}
	connection, channels, requests, e := ssh.NewClientConn(conn, b.profile.Address, config)
	if e != nil {
		return completed, Err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	if conn.SetDeadline(deadline) != nil {
		return completed, Err
	}
	session, e := client.NewSession()
	if e != nil {
		return completed, Err
	}
	defer session.Close()
	in, e := session.StdinPipe()
	if e != nil {
		return completed, Err
	}
	out, e := session.StdoutPipe()
	if e != nil {
		return completed, Err
	}
	session.Stderr = rejectSSHStderr{conn}
	if session.Start(WorkerCommand) != nil {
		return completed, Err
	}
	waited := false
	defer func() {
		if !waited {
			client.Close()
			session.Close()
			session.Wait()
		}
	}()
	h := agentHeader{agentPTYProtocol, nonce, "docker", image, owned.PolicySHA256, ptyRequestDigest(req), workerBinding{b.profile.Machine, b.profile.Boot, b.profile.Architecture, b.profile.WorkerSHA256, b.profile.ConfigSHA256}}
	hello := agentPTYHello{agentPTYProtocol, h, rows, cols}
	stage = "source-free"
	if frameWrite(in, agentHeaderLimit, hello) != nil {
		return completed, Err
	}
	var ready agentPTYReadyFrame
	if frameRead(out, agentHeaderLimit, &ready) != nil || ready.Kind != agentPTYReady || ready.Hello != hello || ctx.Err() != nil || !b.current() {
		return completed, Err
	}
	stage = "owner-terminal"
	if terminal.EnterRaw() != nil || ctx.Err() != nil || !b.current() {
		return completed, Err
	}
	stage = "auth-intake"
	auth, e := readAuth()
	defer clear(auth.Token)
	secret := agentAuth{agentAuthKind, nonce, h.PolicySHA256, h.RequestSHA256, auth.Purpose, auth.Provider, auth.Token}
	if e != nil || !validAgentAuth(secret, h) || agentContains(req.Files, req.Argv, auth.Token) || ctx.Err() != nil || !b.current() {
		return completed, Err
	}
	stage = "request"
	if frameWrite(in, requestLimit, req) != nil || writeAgentAuth(in, secret) != nil {
		return completed, Err
	}
	stage = "start"
	var first agentPTYEvent
	if frameRead(out, agentHeaderLimit, &first) != nil || !validPTYEvent(first, nonce, 1) || first.Kind != "started" {
		return completed, Err
	}
	ioctx, stopIO := context.WithCancel(ctx)
	defer stopIO()
	var writes sync.Mutex
	seq := uint64(0)
	fatal := make(chan error, 2)
	send := func(c agentPTYControl) error {
		writes.Lock()
		defer writes.Unlock()
		if ioctx.Err() != nil {
			return ioctx.Err()
		}
		seq++
		if seq > agentPTYFrameLimit {
			return Err
		}
		c.Nonce = nonce
		c.Sequence = seq
		return frameWrite(in, agentPTYChunk*2, c)
	}
	var pumps sync.WaitGroup
	pumps.Add(2)
	fail := func(e error) {
		select {
		case fatal <- e:
		default:
		}
		cancel()
	}
	go func() {
		defer pumps.Done()
		var data [agentPTYChunk]byte
		var filter ptyDetachFilter
		total := 0
		for {
			n, e := terminal.Read(ioctx, data[:])
			if ioctx.Err() != nil {
				return
			}
			if n < 0 || n > len(data) {
				fail(Err)
				return
			}
			if n > 0 {
				total += n
				if total > outputLimit {
					fail(Err)
					return
				}
				safe, se := filter.feed(data[:n])
				if se != nil {
					fail(Err)
					return
				}
				if len(safe) > 0 && send(agentPTYControl{Kind: "input", Data: safe}) != nil {
					if ioctx.Err() != nil {
						return
					}
					fail(Err)
					return
				}
			}
			if e != nil || n == 0 {
				fail(Err)
				return
			}
		}
	}()
	go func() {
		defer pumps.Done()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		r, c := rows, cols
		changes := 0
		for {
			select {
			case <-ioctx.Done():
				return
			case <-ticker.C:
				nr, nc, e := terminal.Size()
				if e != nil || !ptyGeometry(nr, nc) {
					fail(Err)
					return
				}
				if nr != r || nc != c {
					changes++
					if changes > agentPTYResizeLimit || !b.current() || send(agentPTYControl{Kind: "resize", Rows: nr, Columns: nc}) != nil {
						if ioctx.Err() != nil {
							return
						}
						fail(Err)
						return
					}
					r, c = nr, nc
				}
			}
		}
	}()
	joined := false
	defer func() {
		stopIO()
		if !joined {
			cancel()
			conn.Close()
			pumps.Wait()
		}
	}()
	stage = "stream"
	filter := ptyLiteralFilter{token: auth.Token}
	defer func() { clear(filter.pending) }()
	total := 0
	eventSeq := uint64(1)
	for {
		var event agentPTYEvent
		limit := agentPTYChunk * 2
		if frameRead(out, limit, &event) != nil {
			return completed, Err
		}
		eventSeq++
		if !validPTYEvent(event, nonce, eventSeq) {
			return completed, Err
		}
		switch event.Kind {
		case "output":
			total += len(event.Data)
			if total > outputLimit || filter.write(ctx, terminal, event.Data, false) != nil {
				return completed, Err
			}
		case "ending":
			stage = "ending"
			if filter.write(ctx, terminal, nil, true) != nil {
				return completed, Err
			}
			stopIO()
			joinClosed := make(chan struct{})
			joinTimer := time.AfterFunc(agentPTYJoinLimit, func() { defer close(joinClosed); cancel(); conn.Close() })
			pumps.Wait()
			if !joinTimer.Stop() {
				<-joinClosed
			}
			joined = true
			select {
			case <-fatal:
				return completed, Err
			default:
			}
			if in.Close() != nil {
				return completed, Err
			}
			stage = "result"
			var result agentPTYEvent
			if frameRead(out, resultLimit, &result) != nil || !validPTYEvent(result, nonce, eventSeq+1) || result.Kind != "result" || !validPTYResult(*result.Result, h, req.Candidates) || agentContains(result.Result.Files, nil, auth.Token) {
				return completed, Err
			}
			if realEOF(out) != nil {
				return completed, Err
			}
			stage = "ssh-exit"
			we := session.Wait()
			waited = true
			if we != nil || ctx.Err() != nil {
				return completed, Err
			}
			stage = "owner-binding"
			if !b.current() {
				return completed, Err
			}
			return CompletedPTY{Files: result.Result.Files, GuestExitStatus: nil, Nonce: nonce, RequestSHA256: h.RequestSHA256, binding: b}, nil
		default:
			return completed, Err
		}
	}
}
