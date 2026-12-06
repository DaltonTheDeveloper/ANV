package remotework

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRemoteWorkerRootProtocolOrderingAndRefusals(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("ANV_REQUIRE_ROOT_PROTOCOL") == "1" {
			t.Fatal("mandatory root worker control did not run as root")
		}
		t.Skip("actual isolated root-owned worker protocol fixture required; no guard qualification")
	}
	for _, mode := range []string{"positive", "capability-refusal", "changed-identity", "changed-request", "trailing-request", "cancel-result"} {
		t.Run(mode, func(t *testing.T) {
			base := privateFixture(t)
			states := privateFixture(t)
			cfg := WorkerConfig{workerKind, "docker", "sha256:" + strings.Repeat("d", 64), states, "", ""}
			raw, _ := json.Marshal(cfg)
			name := filepath.Join(base, "config.json")
			fixtureWrite(t, name, raw)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			capCalls, workCalls := 0, 0
			identityCalls := 0
			identity := func() (string, string, string, error) {
				identityCalls++
				self := strings.Repeat("b", 64)
				if mode == "changed-identity" && identityCalls > 1 {
					self = strings.Repeat("c", 64)
				}
				return strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", self, nil
			}
			req := request{strings.Repeat("e", 32), map[string][]byte{"main.txt": []byte("public\n")}, []string{"main.txt"}, []string{"/bin/sleep", "0"}}
			h := header{protocol, req.Nonce, cfg.Backend, cfg.Image, requestDigest(req), workerBinding{strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", runtime.GOARCH, strings.Repeat("b", 64), hash(raw)}}
			var input bytes.Buffer
			frameWrite(&input, headerLimit, h)
			if mode == "changed-request" {
				req.Argv = []string{"/bin/sleep", "1"}
			}
			frameWrite(&input, requestLimit, req)
			if mode == "trailing-request" {
				input.WriteByte(1)
			}
			ops := workerOperations{capability: func(context.Context, string, WorkerConfig) error {
				capCalls++
				if mode == "capability-refusal" {
					return Err
				}
				return nil
			}, work: func(context.Context, string, WorkerConfig, request) (Result, error) {
				workCalls++
				return Result{req.Nonce, req.Files, nil, nil, 0, requestDigest(req)}, nil
			}}
			var output bytes.Buffer
			var writer io.Writer = &output
			if mode == "cancel-result" {
				writer = &cancelResultWriter{buffer: &output, cancel: cancel}
			}
			e := serveUsing(ctx, name, &input, writer, ops, identity)
			if capCalls != 1 {
				t.Fatal("source-free capability ordering")
			}
			if mode == "positive" {
				if e != nil || workCalls != 1 {
					t.Fatal("worker component positive", e)
				}
				var rd ready
				var result Result
				if frameRead(&output, headerLimit, &rd) != nil || rd.Header != h || rd.Architecture != runtime.GOARCH || frameRead(&output, resultLimit, &result) != nil || !validResult(result, h.Nonce, h.RequestSHA256, req.Candidates) || realEOF(&output) != nil {
					t.Fatal("worker envelope")
				}
			} else {
				if e == nil {
					t.Fatal("worker refusal reported success")
				}
				if mode != "cancel-result" && workCalls != 0 {
					t.Fatal("work started on failed intake/binding")
				}
			}
		})
	}
	t.Log("ANV_REMOTE_ROOT_PROTOCOL_PASS")
}

func TestRemoteWorkerRootDescriptionAndRefusals(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("ANV_REQUIRE_ROOT_PROTOCOL") == "1" {
			t.Fatal("mandatory root description control did not run as root")
		}
		t.Skip("native isolated root descriptor fixture required")
	}
	for _, mode := range []string{"actual-self", "changed-config", "replaced-config", "changed-identity", "public-state", "noncanonical", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			base, states := privateFixture(t), privateFixture(t)
			c := WorkerConfig{workerKind, "docker", "sha256:" + strings.Repeat("d", 64), states, "", ""}
			raw, _ := json.Marshal(c)
			name := filepath.Join(base, "config.json")
			fixtureWrite(t, name, raw)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "public-state" {
				if e := os.Chmod(states, 0755); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "noncanonical" {
				if e := os.WriteFile(name, append(raw, '\n'), 0600); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			identity := func() (string, string, string, error) {
				calls++
				if calls == 1 {
					if mode == "changed-config" {
						if e := os.WriteFile(name, bytes.Replace(raw, []byte("sha256:"), []byte("changed:"), 1), 0600); e != nil {
							t.Fatal(e)
						}
					}
					if mode == "replaced-config" {
						if e := os.Rename(name, name+".retained"); e != nil {
							t.Fatal(e)
						}
						fixtureWrite(t, name, raw)
					}
					if mode == "cancel" {
						cancel()
					}
				}
				x := strings.Repeat("b", 64)
				if mode == "changed-identity" && calls > 1 {
					x = strings.Repeat("c", 64)
				}
				return strings.Repeat("a", 32), "11111111-2222-3333-4444-555555555555", x, nil
			}
			var data []byte
			var e error
			if mode == "actual-self" {
				data, e = Describe(ctx, name)
			} else {
				data, e = describeUsing(ctx, name, identity)
			}
			if mode == "actual-self" {
				var d Description
				if e != nil || canonical(data, &d) != nil || !d.valid() || d.Image != c.Image || d.ConfigSHA256 != hash(raw) || bytes.Contains(data, []byte(states)) {
					t.Fatal("actual native description", e)
				}
				w, e := openRunningWorker()
				if e != nil {
					t.Fatal(e)
				}
				m, b, x, e := w.identity()
				closed := w.file.Close()
				if e != nil || closed != nil || d.Machine != m || d.Boot != b || d.WorkerSHA256 != x {
					t.Fatal("held running-image description")
				}
			} else if e == nil || len(data) != 0 {
				t.Fatal("refused descriptor published")
			}
			entries, e := os.ReadDir(states)
			if e != nil || len(entries) != 0 {
				t.Fatal("describe allocated worker state")
			}
		})
	}
	t.Log("ANV_REMOTE_ROOT_DESCRIPTION_PASS")
}

type cancelResultWriter struct {
	buffer *bytes.Buffer
	cancel context.CancelFunc
	writes int
}

func (w *cancelResultWriter) Write(b []byte) (int, error) {
	w.writes++
	n, e := w.buffer.Write(b)
	if w.writes == 4 {
		w.cancel()
	}
	return n, e
}

func TestRemoteWorkerPinsActualRunningImage(t *testing.T) {
	w, e := openRunningWorker()
	if e != nil {
		t.Fatal("actual running image open")
	}
	defer w.file.Close()
	m, b, x, e := w.identity()
	if e != nil || !digestString(m, 32) || !validBoot(b) || !digestString(x, 64) {
		t.Fatal("actual running image identity")
	}
	m2, b2, x2, e := w.identity()
	if e != nil || m != m2 || b != b2 || x != x2 {
		t.Fatal("held running image changed")
	}
}
