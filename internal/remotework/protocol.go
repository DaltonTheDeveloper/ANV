// Package remotework transports public finite coding work to an explicitly
// trusted Linux owner worker. Agent execution stays inside the existing guard.
package remotework

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var Err = errors.New("remote coding worker refused; retain the selected worker state; no result or recovery authority")

// Refusal carries a public connection nonce only. It is neither proof that a
// guest transaction was created nor proof of cleanup or resource absence.
type Refusal struct{ Nonce string }

func (r *Refusal) Error() string {
	return "remote worker refused; connection nonce " + r.Nonce + "; retain profile and guest transaction evidence; cleanup outcome may be unresolved; no result or recovery authority"
}
func (r *Refusal) Unwrap() error { return Err }

const (
	protocol      = "anv-public-finite-remote-work-1"
	WorkerCommand = "/usr/local/libexec/anv remote-worker /etc/anv/remote-worker.json"
	headerLimit   = 4096
	requestLimit  = 24 << 20
	resultLimit   = 68 << 20
	fileLimit     = 1 << 20
	filesLimit    = 16 << 20
	outputLimit   = 16 << 20
)

var component = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var account = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type header struct {
	Kind          string        `json:"kind"`
	Nonce         string        `json:"nonce"`
	Backend       string        `json:"backend"`
	Image         string        `json:"image"`
	RequestSHA256 string        `json:"request_sha256"`
	Expected      workerBinding `json:"expected"`
}

type workerBinding struct {
	Machine      string `json:"machine"`
	Boot         string `json:"boot"`
	Architecture string `json:"architecture"`
	WorkerSHA256 string `json:"worker_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
}

type ready struct {
	Header       header `json:"header"`
	Machine      string `json:"machine"`
	Boot         string `json:"boot"`
	Architecture string `json:"architecture"`
	WorkerSHA256 string `json:"worker_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
}

type request struct {
	Nonce      string            `json:"nonce"`
	Files      map[string][]byte `json:"files"`
	Candidates []string          `json:"candidates"`
	Argv       []string          `json:"argv"`
}

type Result struct {
	Nonce         string            `json:"nonce"`
	Files         map[string][]byte `json:"files"`
	Stdout        []byte            `json:"stdout"`
	Stderr        []byte            `json:"stderr"`
	ExitCode      int               `json:"exit_code"`
	RequestSHA256 string            `json:"request_sha256"`
}

func digestString(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}

func imageString(s string) bool {
	return strings.HasPrefix(s, "sha256:") && digestString(strings.TrimPrefix(s, "sha256:"), 64)
}
func backendString(s string) bool { return s == "docker" || s == "podman" }

func canonical(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return Err
	}
	encoded, e := json.Marshal(value)
	if e != nil || !bytes.Equal(raw, encoded) {
		return Err
	}
	return nil
}

func frameRead(in io.Reader, limit int, value any) error {
	var size [4]byte
	if _, e := io.ReadFull(in, size[:]); e != nil {
		return Err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || uint64(n) > uint64(limit) {
		return Err
	}
	raw := make([]byte, int(n))
	if _, e := io.ReadFull(in, raw); e != nil {
		return Err
	}
	return canonical(raw, value)
}

func frameWrite(out io.Writer, limit int, value any) error {
	raw, e := json.Marshal(value)
	if e != nil || len(raw) == 0 || len(raw) > limit {
		return Err
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	for _, b := range [][]byte{size[:], raw} {
		n, e := out.Write(b)
		if e != nil || n != len(b) {
			return Err
		}
	}
	return nil
}

func realEOF(in io.Reader) error {
	var extra [1]byte
	n, e := in.Read(extra[:])
	if n != 0 || e != io.EOF {
		return Err
	}
	return nil
}

func publicPath(p string) bool {
	if p == ".anv" {
		return true
	}
	if p == "" || len(p) > 4096 || path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	parts := strings.Split(p, "/")
	if len(parts) > 32 {
		return false
	}
	for _, part := range parts {
		if len(part) > 255 || !component.MatchString(part) {
			return false
		}
	}
	return true
}

func publicText(b []byte) bool {
	if len(b) > fileLimit || !utf8.Valid(b) || len(b) > 0 && b[len(b)-1] != '\n' {
		return false
	}
	for _, c := range b {
		if c < 32 && c != '\n' && c != '\t' || c == 127 {
			return false
		}
	}
	return true
}

func validFiles(files map[string][]byte, candidates []string, input bool) bool {
	if files == nil || len(files) > 128 || len(candidates) == 0 || len(candidates) > 128 || input && len(files) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range candidates {
		if !publicPath(p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	total := 0
	for p, b := range files {
		total += len(b)
		if !seen[p] || !publicText(b) || total > filesLimit {
			return false
		}
	}
	return true
}

func validRequest(r request) bool {
	if !digestString(r.Nonce, 32) || !validFiles(r.Files, r.Candidates, true) || len(r.Argv) == 0 || len(r.Argv) > 128 || !strings.HasPrefix(r.Argv[0], "/") {
		return false
	}
	total := 0
	for _, arg := range r.Argv {
		total += len(arg)
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) || total > 16384 {
			return false
		}
	}
	return true
}

func requestDigest(r request) string {
	b, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	return hash(b)
}

func validResult(r Result, nonce, expectedRequest string, candidates []string) bool {
	return r.Nonce == nonce && r.RequestSHA256 == expectedRequest && digestString(expectedRequest, 64) && r.ExitCode >= 0 && r.ExitCode < 125 && len(r.Stdout) <= outputLimit && len(r.Stderr) <= outputLimit && validFiles(r.Files, candidates, false)
}

type cappedOutput struct{ buffer bytes.Buffer }

func (b *cappedOutput) Len() int      { return b.buffer.Len() }
func (b *cappedOutput) Bytes() []byte { return b.buffer.Bytes() }

func (b *cappedOutput) Write(p []byte) (int, error) {
	if len(p) > outputLimit-b.Len() {
		return 0, Err
	}
	return b.buffer.Write(p)
}

func contextOK(ctx context.Context) error {
	if ctx.Err() != nil {
		return Err
	}
	return nil
}
