package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

type fixtureChannel struct {
	mu        sync.Mutex
	failWrite bool
}

func (c *fixtureChannel) Read([]byte) (int, error) { return 0, io.EOF }
func (c *fixtureChannel) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failWrite {
		return 0, errors.New("synthetic output failure")
	}
	return len(b), nil
}
func (c *fixtureChannel) Close() error                                   { return nil }
func (c *fixtureChannel) CloseWrite() error                              { return nil }
func (c *fixtureChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (c *fixtureChannel) Stderr() io.ReadWriter                          { return c }

var _ ssh.Channel = (*fixtureChannel)(nil)

func TestFixtureRecordsActualChildOutcomeAndIO(t *testing.T) {
	for _, test := range []struct {
		name, body                string
		started, normal, complete bool
		code                      int
	}{
		{"zero", "#!/bin/sh\nexit 0\n", true, true, true, 0},
		{"one", "#!/bin/sh\nexit 1\n", true, true, true, 1},
		{"signal", "#!/bin/sh\nkill -TERM $$\n", true, false, true, -1},
		{"missing", "", false, false, false, -1},
		{"io-failure", "#!/bin/sh\necho synthetic-public\nexit 0\n", true, true, false, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "synthetic-worker")
			if test.body != "" {
				if os.WriteFile(binary, []byte(test.body), 0700) != nil {
					t.Fatal("fixture source")
				}
			}
			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			got := runWorker(context.Background(), binary, &fixtureChannel{failWrite: test.name == "io-failure"}, local)
			if got.Started != test.started || got.NormalExit != test.normal || got.ExitCode != test.code || got.IOComplete != test.complete || got.ForcedJoin || got.ContextCancelled {
				t.Fatalf("actual child outcome differs: %+v", got)
			}
		})
	}
}
