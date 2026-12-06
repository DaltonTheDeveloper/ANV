package trustedapplication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"io"
	"os"
	"runtime"
	"strings"
)

type WorkerConfig struct {
	Kind           string   `json:"kind"`
	Backend        string   `json:"backend"`
	Image          string   `json:"image"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	StateParent    string   `json:"state_parent"`
	Authority      []byte   `json:"authority"`
	DataKeys       []string `json:"data_keys"`
}

func (c WorkerConfig) valid() bool {
	return c.Kind == WorkerKind && c.Backend == "docker" && imageString(c.Image) && aa.Digest(c.ManifestSHA256) && localPath(c.StateParent) && len(c.Authority) == 32 && aa.NamesValid(c.DataKeys)
}

type runningWorker struct {
	file *os.File
	info os.FileInfo
}

func openRunningWorker() (*runningWorker, error) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return nil, Err
	}
	// This deliberate fixed kernel magic-link open pins the actual running image,
	// including an old unlinked image after an ordinary atomic binary update.
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, Err
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > 128<<20 {
		f.Close()
		return nil, Err
	}
	return &runningWorker{f, fi}, nil
}

func fixedIdentityFile(name string) (string, error) {
	f, e := os.Open(name)
	if e != nil {
		return "", Err
	}
	b, re := io.ReadAll(io.LimitReader(f, 65))
	ce := f.Close()
	if re != nil || ce != nil || len(b) > 64 {
		return "", Err
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func (w *runningWorker) identity() (machine, boot, executable string, e error) {
	machine, e = fixedIdentityFile("/etc/machine-id")
	if e != nil {
		return "", "", "", Err
	}
	boot, e = fixedIdentityFile("/proc/sys/kernel/random/boot_id")
	if e != nil || !aa.Nonce(machine) || !(aa.WorkerBinding{Machine: machine, Boot: boot, Architecture: runtime.GOARCH, WorkerSHA256: strings.Repeat("0", 64), ConfigSHA256: strings.Repeat("0", 64)}).Valid() {
		return "", "", "", Err
	}
	if _, e = w.file.Seek(0, io.SeekStart); e != nil {
		return "", "", "", Err
	}
	h := sha256.New()
	n, re := io.Copy(h, io.LimitReader(w.file, (128<<20)+1))
	after, ae := w.file.Stat()
	if re != nil || ae != nil || n != w.info.Size() || !os.SameFile(w.info, after) || w.info.Size() != after.Size() || !w.info.ModTime().Equal(after.ModTime()) {
		return "", "", "", Err
	}
	return machine, boot, hex.EncodeToString(h.Sum(nil)), nil
}

func Describe(ctx context.Context, name string) (raw []byte, err error) {
	if contextOK(ctx) != nil || runtime.GOOS != "linux" || os.Geteuid() != 0 || name != ConfigPath {
		return nil, Err
	}
	w, e := openRunningWorker()
	if e != nil {
		return nil, Err
	}
	defer func() {
		if w.file.Close() != nil || ctx.Err() != nil {
			raw = nil
			err = Err
		}
	}()
	c, configHash, current, e := loadWorker(ctx, name, w)
	if e != nil {
		return nil, Err
	}
	m, b, x, e := w.identity()
	if e != nil {
		return nil, Err
	}
	d := Description{DescriptionKind, aa.WorkerBinding{Machine: m, Boot: b, Architecture: runtime.GOARCH, WorkerSHA256: x, ConfigSHA256: configHash}, c.Backend, c.Image, c.ManifestSHA256, aa.Hash(c.Authority), c.DataKeys}
	if !d.valid() || !current() {
		return nil, Err
	}
	raw, e = json.Marshal(d)
	if e != nil {
		return nil, Err
	}
	return raw, nil
}
func loadWorker(ctx context.Context, name string, w *runningWorker) (WorkerConfig, string, func() bool, error) {
	var zero WorkerConfig
	raw, id, e := privateRead(name, aa.PublicLimit)
	if e != nil {
		return zero, "", nil, Err
	}
	defer clear(raw)
	var c WorkerConfig
	if canonical(raw, &c) != nil || !c.valid() {
		return zero, "", nil, Err
	}
	h := hash(raw)
	m, b, x, e := w.identity()
	if e != nil {
		return zero, "", nil, Err
	}
	r, e := os.OpenRoot(c.StateParent)
	if e != nil {
		return zero, "", nil, Err
	}
	rid, re := securefs.RootIdentity(r)
	private := securefs.PrivateRoot(r)
	ce := r.Close()
	if re != nil || ce != nil || !private {
		return zero, "", nil, Err
	}
	current := func() bool {
		if contextOK(ctx) != nil {
			return false
		}
		raw, nid, e := privateRead(name, aa.PublicLimit)
		defer clear(raw)
		if e != nil || nid != id || hash(raw) != h {
			return false
		}
		cm, cb, cx, e := w.identity()
		if e != nil || cm != m || cb != b || cx != x {
			return false
		}
		rr, e := os.OpenRoot(c.StateParent)
		if e != nil {
			return false
		}
		nr, ne := securefs.RootIdentity(rr)
		p := securefs.PrivateRoot(rr)
		ce := rr.Close()
		return ne == nil && ce == nil && p && nr == rid
	}
	if !current() {
		return zero, "", nil, Err
	}
	return c, h, current, nil
}
