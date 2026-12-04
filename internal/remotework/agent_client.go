package remotework

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"sync/atomic"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"golang.org/x/crypto/ssh"
)

func ownedAgentRequest(nonce string, files map[string][]byte, candidates, argv []string, policySHA string) agentRequest {
	r := agentRequest{Kind: agentRequestKind, Nonce: nonce, PolicySHA256: policySHA, Files: make(map[string][]byte, len(files)), Candidates: append([]string(nil), candidates...), Argv: append([]string(nil), argv...)}
	for name, b := range files {
		r.Files[name] = append([]byte(nil), b...)
	}
	return r
}

// Only literal known representations are checked, not arbitrary transformations.
// Private transport/profile inputs must stay outside selected project material.
func agentTransportMaterialAbsent(b *boundProfile, r agentRequest) bool {
	raw, id, e := privateRead(b.profile.KeyPath, 1024)
	if e != nil {
		return false
	}
	defer clear(raw)
	var key transportKey
	e = canonical(raw, &key)
	defer clear(key.Seed)
	if e != nil || id != b.keyIdentity || hash(raw) != b.profile.KeySHA256 || key.Kind != keyKind || len(key.Seed) != 32 {
		return false
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(key.Seed)))
	base64.StdEncoding.Encode(encoded, key.Seed)
	defer clear(encoded)
	hexSeed := make([]byte, hex.EncodedLen(len(key.Seed)))
	hex.Encode(hexSeed, key.Seed)
	defer clear(hexSeed)
	profile, e := json.Marshal(b.profile)
	if e != nil {
		return false
	}
	for _, material := range [][]byte{raw, key.Seed, encoded, hexSeed, profile} {
		if agentContains(r.Files, r.Argv, material) {
			return false
		}
	}
	return b.current()
}

// RunAgent uses the existing pinned SSH trust boundary with a distinct online
// protocol. readAuth is invoked only after the SAME connection's exact worker,
// configured policy and source-free online capability/cleanup confirmation.
// The callback transfers ownership of Token; this function clears it on every
// path. No auth bytes are part of public requests/results/journals or argv.
func RunAgent(parent context.Context, name, expected, image string, files map[string][]byte, candidates, argv []string, policy guard.OnlinePolicy, readAuth func() (guard.LimitedProviderAuth, error)) (completed Completed, err error) {
	if contextOK(parent) != nil || !imageString(image) || readAuth == nil || guard.ValidateOnlinePolicy(policy) != nil {
		return Completed{}, Err
	}
	policySHA := agentPolicyHash(policy)
	var entropy [16]byte
	if _, e := rand.Read(entropy[:]); e != nil {
		return Completed{}, Err
	}
	nonce := hex.EncodeToString(entropy[:])
	stage := "public-request"
	var extendedStderr atomic.Bool
	var workerFacts atomic.Pointer[WorkerFailureFacts]
	var stderrPrefix atomic.Pointer[SSHStderrPrefixFacts]
	defer func() {
		if err != nil {
			completed = Completed{}
			legacyStage := stage
			if extendedStderr.Load() {
				legacyStage = "ssh-extended-stderr"
			}
			err = &agentFailure{refusal: &Refusal{nonce}, stage: closedAgentFailureStage(legacyStage), clientStage: closedAgentFailureStage(stage), stderrSeen: extendedStderr.Load(), worker: workerFacts.Load(), stderrPrefix: stderrPrefix.Load()}
		}
	}()
	req := ownedAgentRequest(nonce, files, candidates, argv, policySHA)
	if !validAgentRequest(req) {
		return Completed{}, Err
	}
	stage = "profile"
	b, e := loadProfile(name, expected)
	if e != nil || b.profile.Backend != "docker" {
		return Completed{}, Err
	}
	stage = "transport-key"
	signer, e := b.signer()
	if e != nil || !agentTransportMaterialAbsent(b, req) {
		return Completed{}, Err
	}
	ctx, cancel := context.WithTimeout(parent, sessionLimit)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			completed = Completed{}
			err = Err
		}
	}()
	deadline, _ := ctx.Deadline()
	stage = "tcp-dial"
	conn, e := (&net.Dialer{Timeout: handshakeLimit}).DialContext(ctx, "tcp", b.profile.Address)
	if e != nil {
		return Completed{}, Err
	}
	defer conn.Close()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(closed); conn.Close() })
	defer func() {
		if !stop() {
			<-closed
		}
	}()
	handshakeEnd := time.Now().Add(handshakeLimit)
	if deadline.Before(handshakeEnd) {
		handshakeEnd = deadline
	}
	stage = "handshake-deadline"
	if conn.SetDeadline(handshakeEnd) != nil {
		return Completed{}, Err
	}
	pinned, _ := base64.StdEncoding.DecodeString(b.profile.HostKey)
	sshConfig := &ssh.ClientConfig{User: b.profile.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !bytes.Equal(key.Marshal(), pinned) {
			return Err
		}
		return nil
	}}
	stage = "ssh-handshake"
	connection, channels, requests, e := ssh.NewClientConn(conn, b.profile.Address, sshConfig)
	if e != nil {
		return Completed{}, Err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	stage = "session-deadline"
	if conn.SetDeadline(deadline) != nil {
		return Completed{}, Err
	}
	stage = "ssh-session"
	session, e := client.NewSession()
	if e != nil {
		return Completed{}, Err
	}
	defer session.Close()
	stage = "stdin-pipe"
	in, e := session.StdinPipe()
	if e != nil {
		return Completed{}, Err
	}
	stage = "stdout-pipe"
	out, e := session.StdoutPipe()
	if e != nil {
		return Completed{}, Err
	}
	session.Stderr = agentRejectSSHStderr{conn, &extendedStderr, &workerFacts, &stderrPrefix}
	stage = "worker-start"
	if session.Start(WorkerCommand) != nil {
		return Completed{}, Err
	}
	waited := false
	defer func() {
		if !waited {
			client.Close()
			session.Close()
			session.Wait()
		}
	}()
	hello := agentHeader{agentProtocol, nonce, "docker", image, policySHA, agentDigest(req), workerBinding{b.profile.Machine, b.profile.Boot, b.profile.Architecture, b.profile.WorkerSHA256, b.profile.ConfigSHA256}}
	stage = "hello-write"
	if frameWrite(in, agentHeaderLimit, hello) != nil {
		return Completed{}, Err
	}
	var ready agentReady
	stage = "ready-frame"
	if frameRead(out, agentHeaderLimit, &ready) != nil {
		return Completed{}, Err
	}
	stage = "ready-kind"
	if ready.Kind != agentReadyKind {
		return Completed{}, Err
	}
	stage = "ready-header"
	if ready.Header != hello {
		return Completed{}, Err
	}
	stage = "ready-context"
	if contextOK(ctx) != nil {
		return Completed{}, Err
	}
	stage = "ready-binding"
	if !b.current() {
		return Completed{}, Err
	}
	// There is no retry after this call or any attempted credential delivery.
	stage = "auth-callback"
	auth, e := readAuth()
	defer clear(auth.Token)
	secret := agentAuth{agentAuthKind, nonce, policySHA, hello.RequestSHA256, auth.Purpose, auth.Provider, auth.Token}
	if e != nil {
		return Completed{}, Err
	}
	stage = "auth-format"
	if !validAgentAuth(secret, hello) {
		return Completed{}, Err
	}
	stage = "auth-public-material"
	if agentContains(req.Files, req.Argv, auth.Token) {
		return Completed{}, Err
	}
	stage = "auth-context"
	if contextOK(ctx) != nil {
		return Completed{}, Err
	}
	stage = "auth-binding"
	if !b.current() {
		return Completed{}, Err
	}
	stage = "public-request-write"
	if frameWrite(in, requestLimit, req) != nil {
		return Completed{}, Err
	}
	stage = "auth-write"
	if writeAgentAuth(in, secret) != nil {
		return Completed{}, Err
	}
	stage = "input-close"
	if in.Close() != nil {
		return Completed{}, Err
	}
	var response agentResult
	stage = "result-frame"
	if frameRead(out, resultLimit, &response) != nil {
		return Completed{}, Err
	}
	stage = "result-kind"
	if response.Kind != agentResultKind {
		return Completed{}, Err
	}
	stage = "result-validation"
	if !validResult(response.Result, nonce, hello.RequestSHA256, req.Candidates) {
		return Completed{}, Err
	}
	stage = "result-auth-material"
	if agentResultContains(response.Result, auth.Token) {
		return Completed{}, Err
	}
	stage = "result-eof"
	if realEOF(out) != nil {
		return Completed{}, Err
	}
	stage = "ssh-wait"
	waitErr := session.Wait()
	waited = true
	if waitErr != nil {
		return Completed{}, Err
	}
	stage = "final-context"
	if contextOK(ctx) != nil {
		return Completed{}, Err
	}
	stage = "final-binding"
	if !b.current() {
		return Completed{}, Err
	}
	return Completed{response.Result, b}, nil
}
