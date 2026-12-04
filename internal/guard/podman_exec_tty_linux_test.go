//go:build linux

package guard

// Synthetic HTTP transport plus actual owned native terminal. This is not an
// installed Podman ACK, guest geometry proof or provider/cleanup qualification.
import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type failTTYInputConn struct {
	net.Conn
	upgraded *atomic.Bool
	failed   chan struct{}
	once     sync.Once
}

func (c *failTTYInputConn) Write(p []byte) (int, error) {
	if c.upgraded.Load() {
		c.once.Do(func() { close(c.failed) })
		return 0, errors.New("synthetic owned socket write failure")
	}
	return c.Conn.Write(p)
}

type detachEOFConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *detachEOFConn) Close() error { c.closed.Store(true); return c.Conn.Close() }
func (c *detachEOFConn) Read(p []byte) (int, error) {
	n, e := c.Conn.Read(p)
	if e != nil && c.closed.Load() {
		return n, io.EOF
	}
	return n, e
}

func podmanTTYWireOwnerControl(t *testing.T, terminal *podmanTerminal) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	id := strings.Repeat("a", 64)
	resized, serverDone := make(chan struct{}), make(chan error, 1)
	mode := os.Getenv("ANV_SYNTHETIC_PODMAN_TERMINAL")
	failedInput := make(chan struct{})
	var upgraded atomic.Bool
	oldNegative := mode == "wire-input-error" || mode == "wire-control-cancel"
	detached := strings.HasPrefix(mode, "wire-detach")
	negative := oldNegative || detached
	var dials, resizes atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		if dials.Add(1) != 1 {
			return nil, Err
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			fail := func() { serverDone <- Err }
			reader := bufio.NewReader(server)
			req, e := http.ReadRequest(reader)
			if e != nil || req.Method != "POST" || req.URL.Path != "/v4.9.3/libpod/exec/"+id+"/start" || req.URL.RawQuery != "" {
				fail()
				return
			}
			data, e := io.ReadAll(io.LimitReader(req.Body, 1024))
			req.Body.Close()
			var body map[string]any
			if e != nil || json.Unmarshal(data, &body) != nil || len(body) != 4 || body["Detach"] != false || body["Tty"] != true || body["h"] != float64(24) || body["w"] != float64(80) {
				fail()
				return
			}
			// Raw bytes arrive with the upgrade and must not be discarded or
			// interpreted as the non-TTY eight-byte multiplex frame header.
			// The complete HTTP request body has already been consumed. Latch
			// before exposing 101 so the client's first raw write cannot race
			// into net.Pipe.Write while this peer waits for failedInput.
			upgraded.Store(true)
			if _, e := io.WriteString(server, "HTTP/1.1 101 UPGRADED\r\nContent-Type: tcp\r\nUpgrade: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\n\r\nguest output\n"); e != nil {
				fail()
				return
			}
			if detached {
				received, e := io.ReadAll(io.LimitReader(reader, 17))
				if e != nil || len(received) != 0 {
					fail()
				} else {
					serverDone <- nil
				}
				return
			}
			if oldNegative {
				select {
				case <-failedInput:
					serverDone <- nil
				case <-ctx.Done():
					fail()
				}
				return
			}
			line, e := reader.ReadString('\n')
			if e != nil || line != "owner input\n" {
				fail()
				return
			}
			select {
			case <-resized:
			case <-ctx.Done():
				fail()
				return
			}
			_, e = io.WriteString(server, "wire input and resize observed\n")
			serverDone <- e
		}()
		if mode == "wire-detach-eof" {
			return &detachEOFConn{Conn: client}, nil
		}
		if oldNegative {
			return &failTTYInputConn{Conn: client, upgraded: &upgraded, failed: failedInput}, nil
		}
		return client, nil
	}
	started := time.Now()
	wire, e := podmanExecTTYAttach(ctx, id, terminal, dial, func(context.Context) error { return nil }, func(control context.Context, rows, columns uint16) error {
		count := resizes.Add(1)
		if count == 1 && rows == 24 && columns == 80 {
			fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_READY")
			if mode == "wire-control-cancel" || mode == "wire-detach-control" {
				<-control.Done()
				return control.Err()
			}
			return nil // acknowledged initial control, separate from body h/w
		}
		if rows != 32 || columns != 120 || count != 2 {
			return Err
		}
		close(resized)
		return nil
	})
	if negative {
		if detached {
			var stage *podmanFailureStage
			if !errors.As(e, &stage) || stage.stage != "TTY owner requested detach" {
				t.Fatal("recognized detach hidden by EOF/control race", e)
			}
		}
		if !errors.Is(e, errPodmanMutationUnknown) || terminal.finish() != nil || time.Since(started) >= 2*time.Second || resizes.Load() != 1 || dials.Load() != 1 {
			t.Fatal("fatal input did not stop/control/join without success", e, resizes.Load(), dials.Load())
		}
		if e := <-serverDone; e != nil {
			t.Fatal("input-error peer control", e)
		}
		fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_JOINED_RESTORED")
		return
	}
	if e != nil || wire.Status != 101 || wire.Upgrade != "application/vnd.docker.raw-stream" || terminal.finish() != nil {
		t.Fatal("synthetic raw attach/owned actor/restore", e)
	}
	if e := <-serverDone; e != nil || dials.Load() != 1 || resizes.Load() != 2 {
		t.Fatal("exact request/input/control count", e, dials.Load(), resizes.Load())
	}
	fmt.Fprintln(os.Stderr, "ANV_PODMAN_TERMINAL_JOINED_RESTORED")
}
