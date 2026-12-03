package remotework

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/crypto/ssh"
)

const keyKind = "anv-remote-worker-transport-key-1"
const profileKind = "anv-remote-worker-profile-1"

type transportKey struct {
	Kind string `json:"kind"`
	Seed []byte `json:"seed"`
}

// Profile contains owner-only transport configuration, never project values or
// agent authentication. Its digest must be retained outside agent control.
type Profile struct {
	Kind         string `json:"kind"`
	Address      string `json:"address"`
	User         string `json:"user"`
	HostKey      string `json:"host_key"`
	KeyPath      string `json:"key_path"`
	KeySHA256    string `json:"key_sha256"`
	Machine      string `json:"machine"`
	Boot         string `json:"boot"`
	Architecture string `json:"architecture"`
	WorkerSHA256 string `json:"worker_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
	Backend      string `json:"backend"`
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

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

func validBoot(s string) bool {
	return len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' && digestString(strings.ReplaceAll(s, "-", ""), 32)
}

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
	return e == nil && k.Type() == ssh.KeyAlgoED25519 && p.Kind == profileKind && account.MatchString(p.User) && localPath(p.KeyPath) && digestString(p.KeySHA256, 64) && digestString(p.Machine, 32) && validBoot(p.Boot) && (p.Architecture == "amd64" || p.Architecture == "arm64") && digestString(p.WorkerSHA256, 64) && digestString(p.ConfigSHA256, 64) && backendString(p.Backend)
}

type boundProfile struct {
	profile                             Profile
	name, digest, identity, keyIdentity string
}

func loadProfile(name, expected string) (*boundProfile, error) {
	if !digestString(expected, 64) {
		return nil, Err
	}
	raw, id, e := privateRead(name, 65536)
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
	if hash(raw) != b.profile.KeySHA256 || canonical(raw, &key) != nil || key.Kind != keyKind || len(key.Seed) != ed25519.SeedSize {
		clear(key.Seed)
		return nil, Err
	}
	defer clear(key.Seed)
	private := ed25519.NewKeyFromSeed(key.Seed)
	signer, e := ssh.NewSignerFromKey(private)
	// The SSH signer retains this separate transport key for this connection.
	// Do not claim guaranteed memory erasure of library-owned copies.
	if e != nil {
		clear(private)
		return nil, Err
	}
	b.keyIdentity = id
	return signer, nil
}

func (b *boundProfile) current() bool {
	p, e := loadProfile(b.name, b.digest)
	if e != nil || p.identity != b.identity || p.profile != b.profile {
		return false
	}
	raw, id, e := privateRead(b.profile.KeyPath, 1024)
	if e != nil {
		return false
	}
	defer clear(raw)
	return id == b.keyIdentity && hash(raw) == b.profile.KeySHA256
}
