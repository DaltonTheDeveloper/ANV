// remotefixture is a synthetic CI SSH peer, never a product backend. It accepts
// only the fixed worker command and executes the administrator-selected ANV
// candidate. It never interprets a remote command or forwards an environment.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/crypto/ssh"
)

const maxConnections = 8

type observation struct {
	Class            string          `json:"classification"`
	BinarySHA256     string          `json:"binary_sha256"`
	Connections      int             `json:"connections"`
	Authenticated    int             `json:"authenticated"`
	ExecAccepted     int             `json:"exec_accepted"`
	RejectedRequests int             `json:"rejected_requests"`
	Completed        int             `json:"completed"`
	Active           int             `json:"active"`
	WorkerExits      []int           `json:"worker_exits"`
	Outcomes         []workerOutcome `json:"outcomes"`
	FullProduct      bool            `json:"full_product_completion"`
}

type workerOutcome struct {
	Started          bool                           `json:"started"`
	NormalExit       bool                           `json:"normal_exit"`
	ExitCode         int                            `json:"exit_code"`
	ContextCancelled bool                           `json:"context_cancelled"`
	ForcedJoin       bool                           `json:"forced_join"`
	IOComplete       bool                           `json:"io_complete"`
	failure          *remotework.WorkerFailureFacts // private diagnostic, not stats schema
}

// This forwards exactly the same bytes/result before observing the first
// bounded chunk. It never buffers raw stderr or changes transport decisions.
type failureObserver struct {
	writer io.Writer
	seen   bool
	facts  *remotework.WorkerFailureFacts
}

func (w *failureObserver) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if len(p) != 0 && !w.seen {
		w.seen = true
		w.facts = remotework.ObserveWorkerFailureChunk(p)
	}
	return n, err
}

type workerFailureObservation struct {
	Ordinal int                            `json:"ordinal"`
	Facts   *remotework.WorkerFailureFacts `json:"facts"`
}

type workerFailureObservations struct {
	Kind         string                     `json:"kind"`
	BinarySHA256 string                     `json:"binary_sha256"`
	Failures     []workerFailureObservation `json:"failures"`
}

func runWorker(ctx context.Context, binary string, channel ssh.Channel, connection net.Conn) workerOutcome {
	o := workerOutcome{ExitCode: -1}
	inRead, inWrite, e := os.Pipe()
	if e != nil {
		return o
	}
	defer inRead.Close()
	defer inWrite.Close()
	outRead, outWrite, e := os.Pipe()
	if e != nil {
		return o
	}
	defer outRead.Close()
	defer outWrite.Close()
	errRead, errWrite, e := os.Pipe()
	if e != nil {
		return o
	}
	defer errRead.Close()
	defer errWrite.Close()
	child := exec.CommandContext(ctx, binary, "remote-worker", "/etc/anv/remote-worker.json")
	child.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/", "API_KEY=synthetic-worker-host-only", "ANV_SYNTHETIC_LEAK=synthetic-worker-host-only"}
	child.Stdin, child.Stdout, child.Stderr = inRead, outWrite, errWrite
	child.Cancel = func() error {
		if child.Process == nil {
			return os.ErrProcessDone
		}
		return child.Process.Signal(syscall.SIGTERM)
	}
	child.WaitDelay = 10 * time.Second
	if child.Start() != nil {
		return o
	}
	o.Started = true
	closeOK := inRead.Close() == nil
	closeOK = outWrite.Close() == nil && closeOK
	closeOK = errWrite.Close() == nil && closeOK
	results := make(chan error, 3)
	go func() {
		_, e := io.Copy(inWrite, channel)
		ce := inWrite.Close()
		if e == nil {
			e = ce
		}
		results <- e
	}()
	go func() { _, e := io.Copy(channel, outRead); results <- e }()
	observed := &failureObserver{writer: channel.Stderr()}
	go func() { _, e := io.Copy(observed, errRead); results <- e }()
	waitErr := child.Wait()
	var exitErr *exec.ExitError
	o.ContextCancelled = ctx.Err() != nil
	if child.ProcessState != nil {
		o.ExitCode = child.ProcessState.ExitCode()
		o.NormalExit = child.ProcessState.Exited() && o.ExitCode >= 0 && !o.ContextCancelled && (waitErr == nil || errors.As(waitErr, &exitErr))
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	ioOK := closeOK
	for n := 0; n < 3; n++ {
		select {
		case e := <-results:
			if e != nil {
				ioOK = false
			}
		case <-timer.C:
			o.ForcedJoin = true
			ioOK = false
			connection.Close()
			channel.Close()
			inWrite.Close()
			outRead.Close()
			errRead.Close()
			for ; n < 3; n++ {
				<-results
			}
			o.IOComplete = false
			o.failure = observed.facts // all three IO users have joined above
			return o
		}
	}
	o.IOComplete = ioOK
	o.failure = observed.facts
	return o
}

func writeNew(name string, value any) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	n, we := f.Write(raw)
	sy, ce := f.Sync(), f.Close()
	if we != nil || n != len(raw) || sy != nil || ce != nil {
		return errors.New("fixture metadata publication refused")
	}
	return nil
}

func candidateHash(name string) (string, error) {
	f, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return "", e
	}
	fi, e := f.Stat()
	if e != nil || fi.Size() <= 0 || fi.Size() > 128<<20 {
		f.Close()
		return "", errors.New("fixture candidate bound")
	}
	h := sha256.New()
	n, re := io.Copy(h, io.LimitReader(f, (128<<20)+1))
	ce := f.Close()
	if re != nil || ce != nil || n != fi.Size() {
		return "", errors.New("fixture candidate read")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func run() error {
	if os.Geteuid() != 0 || len(os.Args) != 5 {
		return errors.New("explicit root fixture requires candidate/public-key/endpoint/stats paths")
	}
	binary, publicPath, endpointPath, statsPath := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	for _, p := range []string{binary, publicPath, endpointPath, statsPath} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errors.New("fixture absolute path required")
		}
	}
	digest, e := candidateHash(binary)
	if e != nil {
		return e
	}
	pubFile, e := securefs.OpenFile(publicPath, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	raw, re := io.ReadAll(io.LimitReader(pubFile, 4097))
	ce := pubFile.Close()
	if re != nil || ce != nil || len(raw) > 4096 {
		return errors.New("fixture public key read")
	}
	public, comment, options, rest, e := ssh.ParseAuthorizedKey(raw)
	if e != nil || public.Type() != ssh.KeyAlgoED25519 || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 || comment != "" {
		return errors.New("fixture expects one public Ed25519 key")
	}
	_, hostPrivate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	host, e := ssh.NewSignerFromKey(hostPrivate)
	if e != nil {
		return e
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer listener.Close()
	signalCtx, stopSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignal()
	ctx, cancel := context.WithTimeout(signalCtx, 20*time.Minute)
	defer cancel()
	var mu sync.Mutex
	var workers sync.WaitGroup
	connections := map[net.Conn]bool{}
	state := observation{Class: "SYNTHETIC_LOOPBACK_FIXED_WORKER_SSH_PEER_ONLY", BinarySHA256: digest, WorkerExits: []int{}}
	closed := make(chan struct{})
	stopClose := context.AfterFunc(ctx, func() {
		defer close(closed)
		listener.Close()
		mu.Lock()
		for c := range connections {
			c.Close()
		}
		mu.Unlock()
	})
	defer func() {
		if !stopClose() {
			<-closed
		}
	}()
	config := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != "anvfixture" || !bytes.Equal(k.Marshal(), public.Marshal()) {
			return nil, errors.New("fixture authentication refused")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	endpoint := map[string]any{"address": listener.Addr().String(), "host_key": base64.StdEncoding.EncodeToString(host.PublicKey().Marshal()), "binary_sha256": digest, "pid": os.Getpid(), "max_connections": maxConnections}
	if writeNew(endpointPath, endpoint) != nil {
		return errors.New("fixture endpoint publication")
	}
	for {
		connection, e := listener.Accept()
		if e != nil {
			break
		}
		mu.Lock()
		state.Connections++
		tooMany := state.Connections > maxConnections
		if !tooMany {
			connections[connection] = true
		}
		mu.Unlock()
		if tooMany {
			connection.Close()
			continue
		}
		workers.Add(1)
		go func(c net.Conn) {
			defer workers.Done()
			defer c.Close()
			defer func() { mu.Lock(); delete(connections, c); mu.Unlock() }()
			c.SetDeadline(time.Now().Add(15 * time.Second))
			server, channels, requests, e := ssh.NewServerConn(c, config)
			if e != nil {
				return
			}
			defer server.Close()
			c.SetDeadline(time.Time{})
			mu.Lock()
			state.Authenticated++
			mu.Unlock()
			requestDone := make(chan struct{})
			go func() { defer close(requestDone); ssh.DiscardRequests(requests) }()
			defer func() { server.Close(); <-requestDone }()
			for incoming := range channels {
				if incoming.ChannelType() != "session" {
					incoming.Reject(ssh.Prohibited, "fixture channel refused")
					mu.Lock()
					state.RejectedRequests++
					mu.Unlock()
					continue
				}
				channel, channelRequests, e := incoming.Accept()
				if e != nil {
					return
				}
				for request := range channelRequests {
					var command struct{ Command string }
					if request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil || command.Command != remotework.WorkerCommand {
						request.Reply(false, nil)
						mu.Lock()
						state.RejectedRequests++
						mu.Unlock()
						continue
					}
					mu.Lock()
					state.ExecAccepted++
					state.Active++
					mu.Unlock()
					request.Reply(true, nil)
					// Fixture forced-command mapping only: this is the exact same
					// candidate passed to the native owner CLI, not a shell string.
					outcome := runWorker(ctx, binary, channel, c)
					exit := 255
					if outcome.NormalExit && outcome.IOComplete && !outcome.ForcedJoin {
						exit = outcome.ExitCode
					}
					mu.Lock()
					state.Active--
					state.Completed++
					state.WorkerExits = append(state.WorkerExits, outcome.ExitCode)
					state.Outcomes = append(state.Outcomes, outcome)
					mu.Unlock()
					channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(exit)}))
					channel.Close()
					return
				}
				channel.Close()
			}
		}(connection)
	}
	workers.Wait()
	mu.Lock()
	defer mu.Unlock()
	if writeNew(statsPath, state) != nil {
		return errors.New("fixture stats publication")
	}
	// Best-effort closed failure hints are separate from stats/result receipts.
	// Failure to publish them cannot replace the original worker outcome.
	failures := workerFailureObservations{Kind: "anv-fixture-worker-failure-hints-1", BinarySHA256: digest, Failures: []workerFailureObservation{}}
	for index, outcome := range state.Outcomes {
		if outcome.failure != nil {
			failures.Failures = append(failures.Failures, workerFailureObservation{index + 1, outcome.failure})
		}
	}
	_ = writeNew(filepath.Join(filepath.Dir(statsPath), "worker-failures.json"), failures)
	if ctx.Err() == context.DeadlineExceeded || state.Active != 0 {
		return errors.New("fixture expired or active")
	}
	return nil
}

func main() {
	if run() != nil {
		os.Stderr.WriteString("synthetic SSH worker fixture refused; retain dedicated state\n")
		os.Exit(1)
	}
}
