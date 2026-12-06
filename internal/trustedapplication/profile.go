// Package trustedapplication is a separate status-only application role.
package trustedapplication

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/crypto/ssh"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

var Err = errors.New("trusted application refused")

const keyKind = "anv-trusted-application-transport-key-1"
const profileKind = "anv-trusted-application-profile-1"
const WorkerCommand = "/usr/local/libexec/anv trusted-app-worker /etc/anv-application/worker.json"
const ConfigPath = "/etc/anv-application/worker.json"
const DescriptionKind = "anv-guarded-application-description-1"
const WorkerKind = "anv-guarded-application-worker-config-1"

type transportKey struct {
	Kind string `json:"kind"`
	Seed []byte `json:"seed"`
}
type Target struct {
	Worker          aa.WorkerBinding `json:"worker"`
	Backend         string           `json:"backend"`
	Image           string           `json:"image"`
	ManifestSHA256  string           `json:"manifest_sha256"`
	AuthoritySHA256 string           `json:"authority_sha256"`
	DataKeys        []string         `json:"data_keys"`
}
type Description struct {
	Kind            string           `json:"kind"`
	Worker          aa.WorkerBinding `json:"worker"`
	Backend         string           `json:"backend"`
	Image           string           `json:"image"`
	ManifestSHA256  string           `json:"manifest_sha256"`
	AuthoritySHA256 string           `json:"authority_sha256"`
	DataKeys        []string         `json:"data_keys"`
}

func (t Target) valid() bool {
	return t.Worker.Valid() && t.Backend == "docker" && imageString(t.Image) && aa.Digest(t.ManifestSHA256) && aa.Digest(t.AuthoritySHA256) && aa.NamesValid(t.DataKeys)
}
func (d Description) target() Target {
	return Target{d.Worker, d.Backend, d.Image, d.ManifestSHA256, d.AuthoritySHA256, d.DataKeys}
}
func (d Description) valid() bool { return d.Kind == DescriptionKind && d.target().valid() }

type Profile struct {
	Kind      string `json:"kind"`
	Address   string `json:"address"`
	User      string `json:"user"`
	HostKey   string `json:"host_key"`
	KeyPath   string `json:"key_path"`
	KeySHA256 string `json:"key_sha256"`
	Target    Target `json:"target"`
}

func hash(b []byte) string            { return aa.Hash(b) }
func canonical(b []byte, v any) error { return aa.Canonical(b, v) }
func contextOK(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return Err
	}
	return nil
}
func imageString(s string) bool {
	return strings.HasPrefix(s, "sha256:") && aa.Digest(strings.TrimPrefix(s, "sha256:"))
}
func localPath(p string) bool {
	if p == "" || !utf8.ValidString(p) || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return false
	}
	if runtime.GOOS == "windows" {
		v := filepath.VolumeName(p)
		return len(v) == 2 && v[1] == ':' && ((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z'))
	}
	return true
}

// Owner-controlled parents and a trusted native owner host remain prerequisites.
// Named identity and content are resampled; hostile same-owner mutation is not
// made impossible by these observations.
func privateRead(name string, limit int) ([]byte, string, error) {
	if !localPath(name) {
		return nil, "", Err
	}
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return nil, "", Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return nil, "", Err
	}
	private := securefs.PrivateRoot(r)
	rc := r.Close()
	if !private || rc != nil {
		return nil, "", Err
	}
	f, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return nil, "", Err
	}
	fi, se := f.Stat()
	id, ie := securefs.Identity(f)
	if se != nil || ie != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > int64(limit) || !securefs.SingleLink(f) || !securefs.Private(f, false) {
		f.Close()
		return nil, "", Err
	}
	b, re := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	after, ae := f.Stat()
	stillPrivate := securefs.Private(f, false)
	ce := f.Close()
	if re != nil || ae != nil || ce != nil || !stillPrivate || len(b) > limit || int64(len(b)) != fi.Size() || !os.SameFile(fi, after) || fi.Size() != after.Size() || !fi.ModTime().Equal(after.ModTime()) {
		clear(b)
		return nil, "", Err
	}
	current, e := securefs.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		clear(b)
		return nil, "", Err
	}
	currentID, e := securefs.Identity(current)
	closed := current.Close()
	if e != nil || closed != nil || currentID != id {
		clear(b)
		return nil, "", Err
	}
	return b, id, nil
}

// Keygen writes a fresh, exclusively created, domain-tagged private transport
// key. Its returned SSH public key is intended for explicit owner provisioning.
func Keygen(name string) (string, error) {
	if !localPath(name) {
		return "", Err
	}
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return "", Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return "", Err
	}
	private := securefs.PrivateRoot(r)
	ce := r.Close()
	if !private || ce != nil {
		return "", Err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, e = rand.Read(seed); e != nil {
		return "", Err
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		return "", Err
	}
	raw, e := json.Marshal(transportKey{keyKind, seed})
	if e != nil {
		return "", Err
	}
	defer clear(raw)
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", Err
	}
	n, we := f.Write(raw)
	sy := f.Sync()
	cl := f.Close()
	if we != nil || n != len(raw) || sy != nil || cl != nil {
		return "", Err
	}
	stored, _, e := privateRead(name, 1024)
	if e != nil {
		return "", Err
	}
	equal := bytes.Equal(stored, raw)
	clear(stored)
	if !equal {
		return "", Err
	}
	return string(ssh.MarshalAuthorizedKey(signer.PublicKey())), nil
}

var account = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func (p Profile) valid() bool {
	a, e := netip.ParseAddrPort(p.Address)
	if e != nil || a.String() != p.Address || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || a.Addr().Zone() != "" || a.Addr().Unmap() != a.Addr() {
		return false
	}
	b, e := base64.StdEncoding.DecodeString(p.HostKey)
	if e != nil || base64.StdEncoding.EncodeToString(b) != p.HostKey {
		return false
	}
	k, e := ssh.ParsePublicKey(b)
	return e == nil && k.Type() == ssh.KeyAlgoED25519 && p.Kind == profileKind && account.MatchString(p.User) && localPath(p.KeyPath) && aa.Digest(p.KeySHA256) && p.Target.valid()
}

type boundProfile struct {
	profile                             Profile
	name, digest, identity, keyIdentity string
}

func loadProfile(name, expected string) (*boundProfile, error) {
	if !aa.Digest(expected) {
		return nil, Err
	}
	raw, id, e := privateRead(name, aa.PublicLimit)
	if e != nil {
		return nil, Err
	}
	defer clear(raw)
	var p Profile
	if hash(raw) != expected || canonical(raw, &p) != nil || !p.valid() {
		return nil, Err
	}
	return &boundProfile{profile: p, name: name, digest: expected, identity: id}, nil
}
func (b *boundProfile) signer() (ssh.Signer, error) {
	raw, id, e := privateRead(b.profile.KeyPath, 1024)
	if e != nil {
		return nil, Err
	}
	defer clear(raw)
	var key transportKey
	e = canonical(raw, &key)
	defer clear(key.Seed)
	if e != nil || hash(raw) != b.profile.KeySHA256 || key.Kind != keyKind || len(key.Seed) != 32 {
		return nil, Err
	}
	keybytes := ed25519.NewKeyFromSeed(key.Seed)
	signer, e := ssh.NewSignerFromKey(keybytes)
	if e != nil {
		clear(keybytes)
		return nil, Err
	}
	b.keyIdentity = id
	return signer, nil
}
func (b *boundProfile) current() bool {
	p, e := loadProfile(b.name, b.digest)
	if e != nil || p.identity != b.identity {
		return false
	}
	a, _ := json.Marshal(p.profile)
	c, _ := json.Marshal(b.profile)
	if !bytes.Equal(a, c) {
		return false
	}
	raw, id, e := privateRead(b.profile.KeyPath, 1024)
	defer clear(raw)
	return e == nil && id == b.keyIdentity && hash(raw) == b.profile.KeySHA256
}
func ReadTarget(ctx context.Context, name, expected string) (Target, error) {
	if contextOK(ctx) != nil {
		return Target{}, Err
	}
	b, e := loadProfile(name, expected)
	if e != nil {
		return Target{}, Err
	}
	return b.profile.Target, nil
}
