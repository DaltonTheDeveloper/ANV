package remotework

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const descriptionKind = "anv-public-worker-description-1"

// Description is explicit trusted-administrator input, never a capability,
// host-key enrollment, VM provenance or no-share attestation.
type Description struct {
	Kind         string `json:"kind"`
	Machine      string `json:"machine"`
	Boot         string `json:"boot"`
	Architecture string `json:"architecture"`
	WorkerSHA256 string `json:"worker_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
	Backend      string `json:"backend"`
	Image        string `json:"image"`
}

func (d Description) valid() bool {
	return d.Kind == descriptionKind && digestString(d.Machine, 32) && validBoot(d.Boot) && (d.Architecture == "amd64" || d.Architecture == "arm64") && digestString(d.WorkerSHA256, 64) && digestString(d.ConfigSHA256, 64) && backendString(d.Backend) && imageString(d.Image)
}

// Describe reads only the administrator's protected configuration and actual
// running Linux executable/kernel identities. It never creates state or calls a
// backend. Transfer its bytes and independently retained digest through a trusted
// administrator channel; never treat network-observed bytes as approval.
func Describe(ctx context.Context, name string) (raw []byte, err error) {
	if contextOK(ctx) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, Err
	}
	w, e := openRunningWorker()
	if e != nil {
		return nil, Err
	}
	defer func() {
		if w.file.Close() != nil || contextOK(ctx) != nil {
			clear(raw)
			raw, err = nil, Err
		}
	}()
	return describeUsing(ctx, name, w.identity)
}

func describeUsing(ctx context.Context, name string, identity func() (string, string, string, error)) ([]byte, error) {
	if contextOK(ctx) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || identity == nil {
		return nil, Err
	}
	raw, configID, e := privateRead(name, 65536)
	if e != nil {
		return nil, Err
	}
	defer clear(raw)
	var c WorkerConfig
	if canonical(raw, &c) != nil || !c.valid() {
		return nil, Err
	}
	machine, boot, executable, e := identity()
	if e != nil {
		return nil, Err
	}
	d := Description{descriptionKind, machine, boot, runtime.GOARCH, executable, hash(raw), c.Backend, c.Image}
	if !d.valid() {
		return nil, Err
	}
	r, e := os.OpenRoot(c.StateParent)
	if e != nil {
		return nil, Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil {
		return nil, Err
	}
	now, id, e := privateRead(name, 65536)
	if e != nil {
		return nil, Err
	}
	defer clear(now)
	m, b, x, e := identity()
	if e != nil || id != configID || hash(now) != d.ConfigSHA256 || m != machine || b != boot || x != executable || contextOK(ctx) != nil {
		return nil, Err
	}
	result, e := json.Marshal(d)
	if e != nil || contextOK(ctx) != nil {
		return nil, Err
	}
	return result, nil
}

// CreateProfile saves explicit administrator bindings with a separately tagged
// owner-private transport key. Inputs are finite native-private files, not stdin
// or server discovery. Failed publication is retained, never overwritten/retried.
func CreateProfile(ctx context.Context, name, key, address, user, hostKey, description, expected string) (string, error) {
	if contextOK(ctx) != nil || !digestString(expected, 64) || !localPath(name) || !localPath(key) || name == key {
		return "", Err
	}
	raw, descriptionID, e := privateRead(description, 8192)
	if e != nil {
		return "", Err
	}
	defer clear(raw)
	var d Description
	if hash(raw) != expected || canonical(raw, &d) != nil || !d.valid() {
		return "", Err
	}
	p := Profile{profileKind, address, user, hostKey, key, "", d.Machine, d.Boot, d.Architecture, d.WorkerSHA256, d.ConfigSHA256, d.Backend}
	// Validate all public fields before opening the transport key.
	p.KeySHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if !p.valid() {
		return "", Err
	}
	keyRaw, keyID, e := privateRead(key, 1024)
	if e != nil {
		return "", Err
	}
	defer clear(keyRaw)
	var k transportKey
	e = canonical(keyRaw, &k)
	defer clear(k.Seed)
	if e != nil || k.Kind != keyKind || len(k.Seed) != ed25519.SeedSize {
		return "", Err
	}
	p.KeySHA256 = hash(keyRaw)
	parent, e := os.Lstat(filepath.Dir(name))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return "", Err
	}
	r, e := os.OpenRoot(filepath.Dir(name))
	if e != nil {
		return "", Err
	}
	private := securefs.PrivateRoot(r)
	closed := r.Close()
	if !private || closed != nil || contextOK(ctx) != nil {
		return "", Err
	}
	data, e := json.Marshal(p)
	if e != nil {
		return "", Err
	}
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", Err
	}
	n, written := f.Write(data)
	synced := f.Sync()
	closed = f.Close()
	if written != nil || n != len(data) || synced != nil || closed != nil || contextOK(ctx) != nil {
		return "", Err
	}
	digest := hash(data)
	bound, e := loadProfile(name, digest)
	if e != nil {
		return "", Err
	}
	if _, e = bound.signer(); e != nil || bound.keyIdentity != keyID || !bound.current() {
		return "", Err
	}
	current, currentID, e := privateRead(description, 8192)
	if e != nil {
		return "", Err
	}
	defer clear(current)
	if currentID != descriptionID || hash(current) != expected || !bound.current() || contextOK(ctx) != nil {
		return "", Err
	}
	return digest, nil
}
