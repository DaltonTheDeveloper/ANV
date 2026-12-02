package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

// Workspace journals contain only nonsecret fixed policy/engine/image/transaction
// identities. They never contain source, selected values, auth, argv or inspect
// dumps. This V1 format authorizes only exact offline Docker workspace cleanup.
type workIntent struct {
	Version     int    `json:"version"`
	Backend     string `json:"backend"`
	Endpoint    string `json:"endpoint"`
	Engine      string `json:"engine_sha256"`
	Image       string `json:"image"`
	Transaction string `json:"transaction"`
	Root        string `json:"root_identity"`
	Lease       string `json:"lease_identity"`
}

type workJournal struct {
	root         *os.Root
	lease        *os.File
	path, rootID string
	intent       workIntent
	cid          string
	volumePath   string
}

func journalRootUnmarked(name string) (*workJournal, error) {
	if name == "" {
		return nil, Err
	}
	a, e := filepath.Abs(name)
	if e != nil {
		return nil, Err
	}
	fi, e := os.Lstat(a)
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, Err
	}
	r, e := os.OpenRoot(a)
	if e != nil {
		return nil, Err
	}
	id, e := securefs.RootIdentity(r)
	if e != nil || !securefs.PrivateRoot(r) {
		r.Close()
		return nil, Err
	}
	return &workJournal{root: r, path: a, rootID: id}, nil
}

func journalRoot(name string) (*workJournal, error) {
	j, e := journalRootUnmarked(name)
	if e != nil {
		return nil, e
	}
	b, e := j.read(".anv-runtime-state")
	if e != nil || string(b) != "ANV-RUNTIME-STATE-1" {
		j.close()
		return nil, Err
	}
	return j, nil
}

// InitRuntimeState creates a distinct owner-private directory. It never adopts
// or repairs an existing vault, project directory or partial initialization.
func InitRuntimeState(name string) error {
	if name == "" || securefs.MkdirPrivate(name) != nil {
		return Err
	}
	j, e := journalRootUnmarked(name)
	if e != nil {
		return e
	}
	defer j.close()
	return j.write(".anv-runtime-state", []byte("ANV-RUNTIME-STATE-1"))
}

func (j *workJournal) close() {
	if j.lease != nil {
		j.lease.Close() // OS releases the lock on ordinary exit and process death.
	}
	j.root.Close()
}
func (j *workJournal) current() bool {
	if !securefs.PrivateRoot(j.root) {
		return false
	}
	fi, e := os.Lstat(j.path)
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	r, e := os.OpenRoot(j.path)
	if e != nil {
		return false
	}
	defer r.Close()
	id, e := securefs.RootIdentity(r)
	return e == nil && id == j.rootID
}
func (j *workJournal) read(suffix string) ([]byte, error) {
	if !j.current() {
		return nil, Err
	}
	f, e := securefs.OpenRootFile(j.root, j.intent.Transaction+suffix, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	if !securefs.Private(f, false) {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, 2049))
	if e != nil || len(b) > 2048 || !j.current() {
		return nil, Err
	}
	return b, nil
}
func (j *workJournal) write(suffix string, b []byte) error {
	if !j.current() || len(b) > 2048 {
		return Err
	}
	f, e := securefs.OpenRootFile(j.root, j.intent.Transaction+suffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return Err
	}
	_, e = f.Write(b)
	if e == nil && securefs.Private(f, false) {
		e = f.Sync()
	} else {
		e = Err
	}
	ce := f.Close()
	if e != nil || ce != nil || securefs.SyncDirectory(j.root) != nil || !j.current() {
		return Err
	}
	return nil
}

// The endpoint and client are deliberately Docker-only. A Podman/VM transport
// needs its own controlled provisioning/service identity, never this record.
func dockerEngine(ctx context.Context, client runtimeClient) (string, error) {
	if client.backendName() != "docker" {
		return "", Err
	}
	b, e := dockerOutput(ctx, client, "info", "--format={{.ID}}")
	s := strings.TrimSpace(string(b))
	if e != nil || len(s) < 16 || len(s) > 128 {
		return "", Err
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_:.", c)) {
			return "", Err
		}
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:]), nil
}

func newWorkJournal(ctx context.Context, directory string, client runtimeClient, image, transaction string) (*workJournal, error) {
	engine, e := dockerEngine(ctx, client)
	if e != nil {
		return nil, Err
	}
	return createWorkJournal(directory, engine, image, transaction)
}

func createWorkJournal(directory, engine, image, transaction string) (*workJournal, error) {
	if !regexpContainerID(engine) || !imageID.MatchString(image) || !podmanTransaction("org.anv.run", transaction) {
		return nil, Err
	}
	j, e := journalRoot(directory)
	if e != nil {
		return nil, e
	}
	j.intent = workIntent{Version: 1, Backend: "docker", Endpoint: "unix:///var/run/docker.sock", Engine: engine, Image: image, Transaction: transaction}
	j.lease, e = securefs.OpenRootFile(j.root, transaction+".lease", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil || !securefs.Private(j.lease, false) || journalLock(j.lease) != nil {
		j.close()
		return nil, Err
	}
	if j.lease.Sync() != nil || securefs.SyncDirectory(j.root) != nil {
		j.close()
		return nil, Err
	}
	j.intent.Root = j.rootID
	j.intent.Lease, e = securefs.Identity(j.lease)
	if e != nil {
		j.close()
		return nil, Err
	}
	b, _ := json.Marshal(j.intent)
	if j.write(".intent.json", b) != nil {
		j.close()
		return nil, Err
	}
	return j, nil
}

func loadWorkJournal(directory, transaction string) (*workJournal, error) {
	if !podmanTransaction("org.anv.run", transaction) {
		return nil, Err
	}
	j, e := journalRoot(directory)
	if e != nil {
		return nil, e
	}
	j.intent.Transaction = transaction
	j.lease, e = securefs.OpenRootFile(j.root, transaction+".lease", os.O_RDONLY, 0)
	if e != nil || !securefs.Private(j.lease, false) || journalLock(j.lease) != nil {
		j.close()
		return nil, Err
	}
	b, e := j.read(".intent.json")
	var v workIntent
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e != nil || d.Decode(&v) != nil {
		j.close()
		return nil, Err
	}
	canonical, _ := json.Marshal(v)
	leaseID, identityErr := securefs.Identity(j.lease)
	if !bytes.Equal(canonical, b) || v.Version != 1 || v.Backend != "docker" || v.Endpoint != "unix:///var/run/docker.sock" || !regexpContainerID(v.Engine) || !imageID.MatchString(v.Image) || v.Transaction != transaction || v.Root != j.rootID || identityErr != nil || v.Lease != leaseID {
		j.close()
		return nil, Err
	}
	j.intent = v
	if _, e = j.root.Lstat(transaction + ".done"); e == nil {
		b, e = j.read(".done")
		if e != nil || string(b) != "observed-absent-v1" {
			j.close()
			return nil, Err
		}
	} else if !os.IsNotExist(e) {
		j.close()
		return nil, Err
	}
	if _, e = j.root.Lstat(transaction + ".volume"); e == nil {
		b, e = j.read(".volume")
		if e != nil || !journalVolumePath(string(b)) {
			j.close()
			return nil, Err
		}
		j.volumePath = string(b)
	} else if !os.IsNotExist(e) {
		j.close()
		return nil, Err
	}
	if _, e = j.root.Lstat(transaction + ".container"); e == nil {
		b, e = j.read(".container")
		if e != nil || !regexpContainerID(string(b)) {
			j.close()
			return nil, Err
		}
		j.cid = string(b)
	} else if !os.IsNotExist(e) {
		j.close()
		return nil, Err
	}
	return j, nil
}

func journalVolumePath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}
func (j *workJournal) volume(p string) error {
	if !journalVolumePath(p) || j.volumePath != "" || j.write(".volume", []byte(p)) != nil {
		return Err
	}
	j.volumePath = p
	return nil
}

func (j *workJournal) done() error {
	if j.cid == "" || j.volumePath == "" {
		return Err
	}
	if _, e := j.root.Lstat(j.intent.Transaction + ".done"); e == nil {
		b, e := j.read(".done")
		if e != nil || string(b) != "observed-absent-v1" {
			return Err
		}
		return nil
	} else if !os.IsNotExist(e) {
		return Err
	}
	return j.write(".done", []byte("observed-absent-v1"))
}

func (j *workJournal) container(id string) error {
	if !regexpContainerID(id) || j.cid != "" {
		return Err
	}
	if j.write(".container", []byte(id)) != nil {
		return Err
	}
	j.cid = id
	return nil
}

// Bounded status capture never forwards stderr (which could include metadata).
func dockerOutput(ctx context.Context, client runtimeClient, args ...string) ([]byte, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	b := &boundedBuffer{limit: 65536, cancel: cancel}
	c := client.command(child, args...)
	c.Stdout = b
	if c.Run() != nil || b.exceeded {
		return nil, Err
	}
	return b.Bytes(), nil
}
