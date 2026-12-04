package remotework

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"
)

const agentPTYProtocol = "anv-public-online-agent-pty-1"
const agentPTYReady = "anv-online-agent-pty-ready-1"
const agentPTYRequestKind = "anv-public-online-agent-pty-request-1"
const agentPTYChunk = 16384
const agentPTYResizeLimit = 16
const agentPTYFrameLimit = 65536
const agentPTYJoinLimit = 3 * time.Second

type AgentTerminal interface {
	Read(context.Context, []byte) (int, error)
	Write(context.Context, []byte) (int, error)
	Size() (uint16, uint16, error)
	EnterRaw() error
	Finish() error
}

type agentPTYHello struct {
	Kind    string      `json:"kind"`
	Header  agentHeader `json:"header"`
	Rows    uint16      `json:"rows"`
	Columns uint16      `json:"columns"`
}
type agentPTYReadyFrame struct {
	Kind  string        `json:"kind"`
	Hello agentPTYHello `json:"hello"`
}
type agentPTYRequest struct {
	Kind         string            `json:"kind"`
	Nonce        string            `json:"nonce"`
	PolicySHA256 string            `json:"policy_sha256"`
	Files        map[string][]byte `json:"files"`
	Candidates   []string          `json:"candidates"`
	Argv         []string          `json:"argv"`
	Rows         uint16            `json:"rows"`
	Columns      uint16            `json:"columns"`
}
type agentPTYResult struct {
	Nonce           string            `json:"nonce"`
	RequestSHA256   string            `json:"request_sha256"`
	Files           map[string][]byte `json:"files"`
	GuestExitStatus *int              `json:"guest_exit_status"`
}

// CompletedPTY has no captured streams or invented Docker guest exit status.
type CompletedPTY struct {
	Files                map[string][]byte
	GuestExitStatus      *int
	Nonce, RequestSHA256 string
	binding              *boundProfile
}

func (c CompletedPTY) Current() bool { return c.binding != nil && c.binding.current() }

type agentPTYControl struct {
	Kind     string `json:"kind"`
	Nonce    string `json:"nonce"`
	Sequence uint64 `json:"sequence"`
	Data     []byte `json:"data,omitempty"`
	Rows     uint16 `json:"rows,omitempty"`
	Columns  uint16 `json:"columns,omitempty"`
}
type agentPTYEvent struct {
	Kind     string          `json:"kind"`
	Nonce    string          `json:"nonce"`
	Sequence uint64          `json:"sequence"`
	Data     []byte          `json:"data,omitempty"`
	Result   *agentPTYResult `json:"result,omitempty"`
}

func ptyGeometry(rows, cols uint16) bool { return rows > 0 && cols > 0 && rows <= 4096 && cols <= 4096 }
func ptyRequestDigest(r agentPTYRequest) string {
	raw, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	return hash(raw)
}
func ptyPublicRequest(r agentPTYRequest) agentRequest {
	return agentRequest{Kind: agentRequestKind, Nonce: r.Nonce, PolicySHA256: r.PolicySHA256, Files: r.Files, Candidates: r.Candidates, Argv: r.Argv}
}
func validPTYRequest(r agentPTYRequest) bool {
	return r.Kind == agentPTYRequestKind && digestString(r.PolicySHA256, 64) && ptyGeometry(r.Rows, r.Columns) && validRequest(request{r.Nonce, r.Files, r.Candidates, r.Argv}) && len(r.Argv) == 3 && r.Argv[0] == "/usr/local/libexec/anv-codex-agent-pty" && r.Argv[1] == "--task" && len(r.Argv[2]) > 0 && len(r.Argv[2]) <= 12000 && strings.TrimSpace(r.Argv[2]) != "" && strings.TrimSpace(r.Argv[2]) != "ANV_ONLINE_CAPABILITY" && strings.TrimSpace(r.Argv[2]) != "ANV_ONLINE_TTY_CAPABILITY"
}
func validPTYResult(r agentPTYResult, h agentHeader, candidates []string) bool {
	return r.GuestExitStatus == nil && validResult(Result{Nonce: r.Nonce, RequestSHA256: r.RequestSHA256, Files: r.Files}, h.Nonce, h.RequestSHA256, candidates)
}
func validPTYControl(c agentPTYControl, nonce string, seq uint64) bool {
	if c.Nonce != nonce || c.Sequence != seq || seq == 0 || seq > agentPTYFrameLimit {
		return false
	}
	switch c.Kind {
	case "input":
		return len(c.Data) > 0 && len(c.Data) <= agentPTYChunk && c.Rows == 0 && c.Columns == 0
	case "resize":
		return len(c.Data) == 0 && ptyGeometry(c.Rows, c.Columns)
	case "abort":
		return len(c.Data) == 0 && c.Rows == 0 && c.Columns == 0
	}
	return false
}
func validPTYEvent(e agentPTYEvent, nonce string, seq uint64) bool {
	if e.Nonce != nonce || e.Sequence != seq || seq == 0 || seq > agentPTYFrameLimit {
		return false
	}
	switch e.Kind {
	case "started", "ending":
		return len(e.Data) == 0 && e.Result == nil
	case "output":
		return len(e.Data) > 0 && len(e.Data) <= agentPTYChunk && e.Result == nil
	case "result":
		return len(e.Data) == 0 && e.Result != nil
	}
	return false
}

// Hold only a possible literal-token prefix across frame boundaries. This is
// not DLP and cannot protect encoded or intentionally transformed credentials.
type ptyLiteralFilter struct{ token, pending []byte }

func (f *ptyLiteralFilter) write(ctx context.Context, t AgentTerminal, b []byte, final bool) error {
	f.pending = append(f.pending, b...)
	if len(f.token) == 0 || bytes.Contains(f.pending, f.token) {
		return Err
	}
	keep := 0
	if !final {
		for n := 1; n < len(f.token) && n <= len(f.pending); n++ {
			if bytes.Equal(f.pending[len(f.pending)-n:], f.token[:n]) {
				keep = n
			}
		}
	}
	count := len(f.pending) - keep
	if count > 0 {
		n, e := t.Write(ctx, f.pending[:count])
		if e != nil || n != count {
			return Err
		}
	}
	rest := append([]byte(nil), f.pending[count:]...)
	clear(f.pending)
	f.pending = rest
	return nil
}

// The owner-reserved detach pair never reaches the worker's Docker CLI.
type ptyDetachFilter struct{ pending bool }

func (f *ptyDetachFilter) feed(b []byte) ([]byte, error) {
	out := make([]byte, 0, len(b)+1)
	for _, v := range b {
		if f.pending {
			f.pending = false
			if v == 17 {
				return nil, Err
			}
			out = append(out, 16)
		}
		if v == 16 {
			f.pending = true
		} else {
			out = append(out, v)
		}
	}
	return out, nil
}
func readPTYControl(in io.Reader, c *agentPTYControl) error {
	var first [1]byte
	n, e := in.Read(first[:])
	if n == 0 && e == io.EOF {
		return io.EOF
	}
	if n != 1 || e != nil {
		return Err
	}
	return frameRead(io.MultiReader(bytes.NewReader(first[:]), in), agentPTYChunk*2, c)
}

// AgentPTYRefusal carries only a fixed new-mode phase and public nonce. It adds
// no transaction-existence, guest-status, result or recovery assertion.
type AgentPTYRefusal struct{ Nonce, Stage string }

func (e *AgentPTYRefusal) Error() string {
	return "remote online PTY refused (" + closedAgentPTYStage(e.Stage) + "); connection nonce " + e.Nonce + "; retain worker state; no result or recovery authority"
}
func (e *AgentPTYRefusal) Unwrap() error { return &Refusal{e.Nonce} }
func closedAgentPTYStage(stage string) string {
	switch stage {
	case "preflight", "pinned-ssh", "source-free", "owner-terminal", "auth-intake", "request", "start", "stream", "ending", "result", "ssh-exit", "owner-binding":
		return stage
	}
	return "unavailable"
}
