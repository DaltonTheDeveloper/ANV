package remotework

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

const sessionLimit = 30 * time.Minute
const handshakeLimit = 30 * time.Second

// Completed can be obtained only from the checked connection path. Resample its
// local owner binding after any potentially blocking output, before patch use.
type Completed struct {
	Result
	binding *boundProfile
}

func (c Completed) Current() bool { return c.binding != nil && c.binding.current() }

// Run accepts public reviewed file bytes only. Profile/key material stays in the
// owner process and is never part of the worker request or agent environment.
// A nil file map selects only the source-free capability check.
func Run(parent context.Context, name, expected, image string, files map[string][]byte, candidates, argv []string) (completed Completed, err error) {
	if contextOK(parent) != nil || !imageString(image) {
		return Completed{}, Err
	}
	check := files == nil
	var entropy [16]byte
	if _, e := rand.Read(entropy[:]); e != nil {
		return Completed{}, Err
	}
	nonce := hex.EncodeToString(entropy[:])
	defer func() {
		if err != nil {
			completed = Completed{}
			err = &Refusal{nonce}
		}
	}()
	req := request{nonce, files, candidates, argv}
	if check && (len(candidates) != 0 || len(argv) != 0) || !check && !validRequest(req) {
		return Completed{}, Err
	}
	b, e := loadProfile(name, expected)
	if e != nil {
		return Completed{}, Err
	}
	signer, e := b.signer()
	if e != nil {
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
	if conn.SetDeadline(handshakeEnd) != nil {
		return Completed{}, Err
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
		return Completed{}, Err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	if conn.SetDeadline(deadline) != nil {
		return Completed{}, Err
	}
	session, e := client.NewSession()
	if e != nil {
		return Completed{}, Err
	}
	defer session.Close()
	in, e := session.StdinPipe()
	if e != nil {
		return Completed{}, Err
	}
	out, e := session.StdoutPipe()
	if e != nil {
		return Completed{}, Err
	}
	// Stderr is drained without rendering arbitrary worker/server diagnostics.
	// The fixed protocol, SSH exit status and original guest evidence carry result.
	session.Stderr = rejectSSHStderr{conn}
	if session.Start(WorkerCommand) != nil {
		return Completed{}, Err
	}
	requestSHA := ""
	if !check {
		requestSHA = requestDigest(req)
	}
	hello := header{protocol, nonce, b.profile.Backend, image, requestSHA, workerBinding{b.profile.Machine, b.profile.Boot, b.profile.Architecture, b.profile.WorkerSHA256, b.profile.ConfigSHA256}}
	waited := false
	defer func() {
		if !waited {
			client.Close()
			session.Close()
			session.Wait()
		}
	}()
	if frameWrite(in, headerLimit, hello) != nil {
		return Completed{}, Err
	}
	var receipt ready
	if frameRead(out, headerLimit, &receipt) != nil || receipt.Header != hello || receipt.Machine != b.profile.Machine || receipt.Boot != b.profile.Boot || receipt.Architecture != b.profile.Architecture || receipt.WorkerSHA256 != b.profile.WorkerSHA256 || receipt.ConfigSHA256 != b.profile.ConfigSHA256 || contextOK(ctx) != nil || !b.current() {
		return Completed{}, Err
	}
	if !check && frameWrite(in, requestLimit, req) != nil {
		return Completed{}, Err
	}
	if in.Close() != nil {
		return Completed{}, Err
	}
	var result Result
	if !check {
		if frameRead(out, resultLimit, &result) != nil || !validResult(result, nonce, requestSHA, candidates) {
			return Completed{}, Err
		}
	}
	if realEOF(out) != nil {
		return Completed{}, Err
	}
	waitErr := session.Wait()
	waited = true
	if waitErr != nil || contextOK(ctx) != nil || !b.current() {
		return Completed{}, Err
	}
	return Completed{result, b}, nil
}

// Any SSH extended stderr is unexpected on a successful fixed worker protocol.
// Refuse immediately and close only this owned connection; never render it.
type rejectSSHStderr struct{ connection net.Conn }

func (w rejectSSHStderr) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	w.connection.Close()
	return 0, Err
}
