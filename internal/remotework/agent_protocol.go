package remotework

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

const (
	agentProtocol    = "anv-public-online-agent-1"
	agentReadyKind   = "anv-online-agent-capability-ready-1"
	agentRequestKind = "anv-public-online-agent-request-1"
	agentAuthKind    = "anv-separate-limited-agent-auth-1"
	agentResultKind  = "anv-public-online-agent-result-1"
	agentHeaderLimit = 4096
	agentAuthLimit   = 24576
)

type agentHeader struct {
	Kind          string        `json:"kind"`
	Nonce         string        `json:"nonce"`
	Backend       string        `json:"backend"`
	Image         string        `json:"image"`
	PolicySHA256  string        `json:"policy_sha256"`
	RequestSHA256 string        `json:"request_sha256"`
	Expected      workerBinding `json:"expected"`
}

type agentReady struct {
	Kind   string      `json:"kind"`
	Header agentHeader `json:"header"`
}

type agentRequest struct {
	Kind         string            `json:"kind"`
	Nonce        string            `json:"nonce"`
	PolicySHA256 string            `json:"policy_sha256"`
	Files        map[string][]byte `json:"files"`
	Candidates   []string          `json:"candidates"`
	Argv         []string          `json:"argv"`
}

// This frame is separate from every public request, result and journal. Only
// the same pinned, capability-checked connection may carry its bounded bytes.
type agentAuth struct {
	Kind          string `json:"kind"`
	Nonce         string `json:"nonce"`
	PolicySHA256  string `json:"policy_sha256"`
	RequestSHA256 string `json:"request_sha256"`
	Purpose       string `json:"purpose"`
	Provider      string `json:"provider"`
	Token         []byte `json:"token"`
}

type agentResult struct {
	Kind   string `json:"kind"`
	Result Result `json:"result"`
}

func agentPolicyHash(policy guard.OnlinePolicy) string {
	b, e := json.Marshal(policy)
	if e != nil {
		return ""
	}
	return hash(b)
}

func agentDigest(r agentRequest) string {
	b, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	return hash(b)
}

func validAgentRequest(r agentRequest) bool {
	return r.Kind == agentRequestKind && digestString(r.PolicySHA256, 64) && validRequest(request{r.Nonce, r.Files, r.Candidates, r.Argv}) &&
		len(r.Argv) == 3 && r.Argv[0] == "/usr/local/libexec/anv-codex-agent" && r.Argv[1] == "--task" && len(r.Argv[2]) >= 1 && len(r.Argv[2]) <= 12000 && strings.TrimSpace(r.Argv[2]) != "" && strings.TrimSpace(r.Argv[2]) != "ANV_ONLINE_CAPABILITY"
}

func validAgentAuth(a agentAuth, h agentHeader) bool {
	if a.Kind != agentAuthKind || a.Nonce != h.Nonce || a.PolicySHA256 != h.PolicySHA256 || a.RequestSHA256 != h.RequestSHA256 {
		return false
	}
	return guard.ValidateLimitedProviderAuth(guard.LimitedProviderAuth{Purpose: a.Purpose, Provider: a.Provider, Token: a.Token}) == nil
}

func readAgentFrame(in io.Reader, limit int) ([]byte, error) {
	var prefix [4]byte
	if _, e := io.ReadFull(in, prefix[:]); e != nil {
		return nil, Err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || uint64(n) > uint64(limit) {
		return nil, Err
	}
	raw := make([]byte, int(n))
	if _, e := io.ReadFull(in, raw); e != nil {
		clear(raw)
		return nil, Err
	}
	return raw, nil
}

func writeAgentAuth(out io.Writer, a agentAuth) error {
	raw, e := json.Marshal(a)
	defer clear(raw)
	if e != nil || len(raw) == 0 || len(raw) > agentAuthLimit {
		return Err
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(raw)))
	for _, data := range [][]byte{prefix[:], raw} {
		n, e := out.Write(data)
		if e != nil || n != len(data) {
			return Err
		}
	}
	return nil
}

func readAgentAuth(in io.Reader, h agentHeader) (a agentAuth, err error) {
	defer func() {
		if err != nil {
			clear(a.Token)
			a = agentAuth{}
		}
	}()
	raw, e := readAgentFrame(in, agentAuthLimit)
	if e != nil {
		return a, Err
	}
	defer clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&a) != nil {
		return a, Err
	}
	encoded, e := json.Marshal(a)
	defer clear(encoded)
	if e != nil || !bytes.Equal(raw, encoded) || !validAgentAuth(a, h) {
		return a, Err
	}
	return a, nil
}

func agentContains(files map[string][]byte, argv []string, secret []byte) bool {
	if len(secret) == 0 {
		return true
	}
	for _, b := range files {
		if bytes.Contains(b, secret) {
			return true
		}
	}
	for _, s := range argv {
		if bytes.Contains([]byte(s), secret) {
			return true
		}
	}
	return false
}

func agentResultContains(r Result, secret []byte) bool {
	return agentContains(r.Files, nil, secret) || bytes.Contains(r.Stdout, secret) || bytes.Contains(r.Stderr, secret)
}
