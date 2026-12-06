// Package applicationapproval defines only the distinct guarded-application
// policy and wire domains. It grants no vault, agent, or native-host execution.
package applicationapproval

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var Err = errors.New("guarded application refused")

const (
	PlanKind        = "anv-guarded-application-plan-1"
	Profile         = "guarded-env-application-1"
	BootstrapPath   = "/usr/local/libexec/anv-application-bootstrap"
	ApplicationPath = "/application"
	FixedPATH       = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	PublicLimit     = 64 << 10
	SelectedLimit   = 2 << 20
	ValueLimit      = 64 << 10
	ValuesLimit     = 1 << 20
	MaxLifetime     = 15 * time.Minute
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var bootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var dataName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

func Hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func Digest(s string) bool   { return hex64.MatchString(s) }
func Nonce(s string) bool    { return hex32.MatchString(s) }

type RootBinding struct {
	OS              string `json:"os"`
	Architecture    string `json:"architecture"`
	Identity        string `json:"identity"`
	AuthoritySHA256 string `json:"authority_sha256"`
	VaultSHA256     string `json:"vault_sha256"`
}

func (r RootBinding) Valid() bool {
	return (r.OS == "linux" || r.OS == "darwin" || r.OS == "windows") && (r.Architecture == "amd64" || r.Architecture == "arm64") && len(r.Identity) > 0 && len(r.Identity) <= 1024 && utf8.ValidString(r.Identity) && !strings.ContainsAny(r.Identity, "\x00\r\n") && Digest(r.AuthoritySHA256) && Digest(r.VaultSHA256)
}

type WorkerBinding struct {
	Machine      string `json:"machine"`
	Boot         string `json:"boot"`
	Architecture string `json:"architecture"`
	WorkerSHA256 string `json:"worker_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
}

func (w WorkerBinding) Valid() bool {
	return hex32.MatchString(w.Machine) && bootID.MatchString(w.Boot) && (w.Architecture == "amd64" || w.Architecture == "arm64") && Digest(w.WorkerSHA256) && Digest(w.ConfigSHA256)
}

type Plan struct {
	Kind                string        `json:"kind"`
	Version             int           `json:"version"`
	Root                RootBinding   `json:"root"`
	WorkerProfileSHA256 string        `json:"worker_profile_sha256"`
	Worker              WorkerBinding `json:"worker"`
	Backend             string        `json:"backend"`
	Image               string        `json:"image"`
	ManifestSHA256      string        `json:"manifest_sha256"`
	Profile             string        `json:"profile"`
	Argv                []string      `json:"argv"`
	Keys                []string      `json:"keys"`
	Network             string        `json:"network"`
	Input               string        `json:"input"`
	Output              string        `json:"output"`
	Artifacts           string        `json:"artifacts"`
	ExpiresUnix         int64         `json:"expires_unix"`
	Nonce               string        `json:"nonce"`
}

func DataKey(n string) bool {
	if !dataName.MatchString(n) {
		return false
	}
	u := strings.ToUpper(n)
	for _, p := range []string{"LD_", "DYLD_", "_RLD_", "PYTHON", "NODE", "NPM_CONFIG_", "RUBY", "GEM_", "BUNDLE_", "PERL", "PHP", "JAVA_", "JDK_", "_JAVA_", "DOTNET_", "COMPLUS_", "XDG_", "SSH_", "DOCKER_", "LC_", "NSS_", "MALLOC_"} {
		if strings.HasPrefix(u, p) {
			return false
		}
	}
	switch u {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "OLDPWD", "TMP", "TMPDIR", "TEMP", "IFS", "ENV", "BASH_ENV", "BASHOPTS", "CDPATH", "SHELLOPTS", "PROMPT_COMMAND", "TERM", "TERMCAP", "COLORTERM", "GODEBUG", "GOTRACEBACK", "GOGC", "GOMEMLIMIT", "GOENV", "GOTOOLCHAIN", "GOPATH", "GOMODCACHE", "CONTAINER_HOST", "GCONV_PATH", "LOCPATH", "NLSPATH", "GLIBC_TUNABLES", "LIBPATH", "SHLIB_PATH", "TZ", "TZDIR", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "LANG", "LANGUAGE", "CHARSET", "CLASSPATH", "PHPRC":
		return false
	}
	return true
}
func NamesValid(names []string) bool {
	if len(names) < 1 || len(names) > 128 {
		return false
	}
	seen := map[string]bool{}
	for i, n := range names {
		u := strings.ToUpper(n)
		if !DataKey(n) || seen[u] || (i > 0 && names[i-1] >= n) {
			return false
		}
		seen[u] = true
	}
	return true
}
func NamesAllowed(names, allow []string) bool {
	if !NamesValid(names) || !NamesValid(allow) {
		return false
	}
	m := map[string]bool{}
	for _, n := range allow {
		m[n] = true
	}
	for _, n := range names {
		if !m[n] {
			return false
		}
	}
	return true
}
func ArgvValid(argv []string) bool {
	if len(argv) < 1 || len(argv) > 128 || argv[0] != ApplicationPath || path.Clean(argv[0]) != argv[0] {
		return false
	}
	total := 0
	for _, a := range argv {
		total += len(a)
		if !utf8.ValidString(a) || strings.ContainsRune(a, 0) {
			return false
		}
	}
	return total <= 16384
}
func (p Plan) Valid(now time.Time) bool {
	return p.Kind == PlanKind && p.Version == 1 && p.Root.Valid() && Digest(p.WorkerProfileSHA256) && p.Worker.Valid() && p.Backend == "docker" && strings.HasPrefix(p.Image, "sha256:") && Digest(strings.TrimPrefix(p.Image, "sha256:")) && Digest(p.ManifestSHA256) && p.Profile == Profile && ArgvValid(p.Argv) && NamesValid(p.Keys) && p.Network == "none" && p.Input == "none" && p.Output == "discard" && p.Artifacts == "none" && p.ExpiresUnix > now.Unix() && p.ExpiresUnix <= now.Add(MaxLifetime).Unix() && Digest(p.Nonce)
}
func Canonical(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		return Err
	}
	b, e := json.Marshal(v)
	if e != nil || !bytes.Equal(raw, b) {
		return Err
	}
	return nil
}
func Decode(raw []byte, now time.Time) (Plan, error) {
	var p Plan
	if len(raw) == 0 || len(raw) > PublicLimit || Canonical(raw, &p) != nil || !p.Valid(now) {
		return Plan{}, Err
	}
	return p, nil
}
func Sign(raw []byte, key ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if _, e := Decode(raw, now); e != nil || len(key) != ed25519.PrivateKeySize {
		return nil, Err
	}
	return ed25519.Sign(key, append([]byte("ANV-GUARDED-APPLICATION-APPROVAL-1\n"), raw...)), nil
}

type Proof struct {
	Plan      []byte `json:"plan"`
	Signature []byte `json:"signature"`
	Authority []byte `json:"authority"`
}
type Verified struct {
	plan             Plan
	proof            Proof
	receipt, request string
}

func Verify(proof Proof, now time.Time) (Verified, error) {
	p, e := Decode(proof.Plan, now)
	if e != nil || len(proof.Signature) != ed25519.SignatureSize || len(proof.Authority) != ed25519.PublicKeySize || Hash(proof.Authority) != p.Root.AuthoritySHA256 || !ed25519.Verify(ed25519.PublicKey(proof.Authority), append([]byte("ANV-GUARDED-APPLICATION-APPROVAL-1\n"), proof.Plan...), proof.Signature) {
		return Verified{}, Err
	}
	owned := Proof{bytes.Clone(proof.Plan), bytes.Clone(proof.Signature), bytes.Clone(proof.Authority)}
	b, _ := json.Marshal(owned)
	return Verified{p, owned, Hash(append([]byte("ANV-GUARDED-APPLICATION-USE-1\n"), b...)), Hash(b)}, nil
}
func (v Verified) Plan() Plan {
	p := v.plan
	p.Argv = append([]string(nil), p.Argv...)
	p.Keys = append([]string(nil), p.Keys...)
	return p
}
func (v Verified) Proof() Proof {
	return Proof{bytes.Clone(v.proof.Plan), bytes.Clone(v.proof.Signature), bytes.Clone(v.proof.Authority)}
}
func (v Verified) Receipt() string       { return v.receipt }
func (v Verified) RequestSHA256() string { return v.request }
func (v Verified) Current(now time.Time) bool {
	return Digest(v.receipt) && Digest(v.request) && v.plan.Valid(now)
}
