package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
)

type workerFailureWrite struct {
	bytes.Buffer
	writes int
}

func (w *workerFailureWrite) Write(b []byte) (int, error) { w.writes++; return w.Buffer.Write(b) }

func TestRemoteWorkerFailureRenderingExactCommandOnly(t *testing.T) {
	for _, args := range [][]string{
		{"remote-worker", "/etc/anv/remote-worker.json"},
		{"remote-worker", "/private/other-config"},
		{"remote-worker", "/etc/anv/remote-worker.json", "extra"},
		{"remote-check", "/etc/anv/remote-worker.json"},
		{"remote-agent-pty-worker"}, nil,
	} {
		for _, err := range []error{nil, errors.New("private"), remotework.Err} {
			out := &workerFailureWrite{}
			want := len(args) == 2 && args[0] == "remote-worker" && args[1] == "/etc/anv/remote-worker.json" && err == remotework.Err
			if renderRemoteWorkerRefusal(args, err, out) != want {
				t.Fatal("diagnostic rendering broadened")
			}
			if !want && out.Len() != 0 {
				t.Fatal("ordinary/success path wrote metadata")
			}
			if want && (out.writes != 1 || !strings.HasPrefix(out.String(), "ANV_REMOTE_WORKER_FAILURE ") || !strings.HasSuffix(out.String(), "ANV: "+remotework.Err.Error()+"\n") || len(strings.Split(out.String(), "\n")) != 3) {
				t.Fatal("worker record/generic refusal rendering changed")
			}
		}
	}
}
