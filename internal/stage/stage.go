// Package stage creates digest-bound reviewed snapshots and text patches.
package stage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DaltonTheDeveloper/ANV/internal/dotenv"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var Err = errors.New("staging refused")
var component = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

const manifestName = "ANV-MANIFEST.json"
const attestationName = "ANV-PROJECTION.sig"
const maxFile = 1 << 20

type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Manifest struct {
	Version int     `json:"version"`
	Files   []Entry `json:"files"`
}

func valid(p string) bool {
	if p == ".anv" {
		return true
	}
	if p == manifestName || p == attestationName || p == "" || path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if !component.MatchString(c) {
			return false
		}
	}
	return true
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func read(r *os.Root, p string) ([]byte, error) {
	return readChecked(r, p, nil)
}
func readChecked(r *os.Root, p string, check func(string, *os.File, []byte) error) ([]byte, error) {
	if p != manifestName && p != attestationName && !valid(p) {
		return nil, Err
	}
	parts := strings.Split(p, "/")
	for i := range parts {
		fi, e := r.Lstat(strings.Join(parts[:i+1], "/"))
		if e != nil || fi.Mode()&os.ModeSymlink != 0 || (i < len(parts)-1 && !fi.IsDir()) {
			return nil, Err
		}
	}
	f, e := securefs.OpenRootFile(r, p, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, Err
	}
	if !securefs.SingleLink(f) {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil || len(b) > maxFile {
		return nil, Err
	}
	if check != nil && check(p, f, b) != nil {
		clear(b)
		return nil, Err
	}
	return b, nil
}
func text(b []byte) bool {
	if !utf8.Valid(b) || (len(b) > 0 && b[len(b)-1] != '\n') {
		return false
	}
	for _, c := range b {
		if c < 32 && c != '\n' && c != '\t' {
			return false
		}
		if c == 127 {
			return false
		}
	}
	return true
}

// Create copies only explicitly selected regular text files. The returned digest
// binds the exact manifest. Files are read-only; digest verification detects edits.
func Create(source, dest string, selection []string) (string, error) {
	return create(source, dest, selection, nil)
}

// ProjectionPolicy is supplied by the authenticated owner vault operation,
// never by project config. Allow examines the same bytes that will be copied.
type ProjectionPolicy interface {
	Validate(*os.Root, string) error
	Allow(string, *os.File, []byte) error
	Attest([]byte) ([]byte, error)
}

func CreateProjected(source, dest string, selection []string, policy ProjectionPolicy) (string, error) {
	if policy == nil {
		return "", Err
	}
	return create(source, dest, selection, policy)
}

func create(source, dest string, selection []string, policy ProjectionPolicy) (string, error) {
	if len(selection) == 0 || len(selection) > 128 {
		return "", Err
	}
	names := append([]string(nil), selection...)
	sort.Strings(names)
	src, e := os.OpenRoot(source)
	if e != nil {
		return "", Err
	}
	defer src.Close()
	m := Manifest{Version: 1}
	var check func(string, *os.File, []byte) error
	if policy != nil {
		if policy.Validate(src, dest) != nil {
			return "", Err
		}
		m.Version = 2
		check = policy.Allow
	}
	data := map[string][]byte{}
	total := 0
	for i, p := range names {
		if !valid(p) || (i > 0 && names[i-1] == p) {
			return "", Err
		}
		b, e := readChecked(src, p, check)
		if e != nil || !text(b) || (p == ".anv" && !references(b)) {
			return "", Err
		}
		total += len(b)
		if total > 16*maxFile {
			return "", Err
		}
		data[p] = b
		m.Files = append(m.Files, Entry{p, digest(b)})
	}
	manifest, e := json.Marshal(m)
	if e != nil {
		return "", Err
	}
	var attestation []byte
	if policy != nil {
		attestation, e = policy.Attest(manifest)
		if e != nil || len(attestation) != ed25519.SignatureSize {
			return "", Err
		}
	}
	// Validate all input before creating anything. Failed writes are preserved for
	// owner inspection, never recursively deleted by the CLI.
	if e = securefs.MkdirPrivate(dest); e != nil {
		return "", Err
	}
	dst, e := os.OpenRoot(dest)
	if e != nil {
		return "", Err
	}
	defer dst.Close()
	dirs := map[string]bool{}
	for _, p := range names {
		parent := path.Dir(p)
		if parent != "." {
			if e = dst.MkdirAll(parent, 0700); e != nil {
				return "", Err
			}
			for parent != "." {
				dirs[parent] = true
				parent = path.Dir(parent)
			}
		}
		if e = write(dst, p, data[p]); e != nil {
			return "", Err
		}
	}
	if e = write(dst, manifestName, manifest); e != nil {
		return "", Err
	}
	if policy != nil && write(dst, attestationName, attestation) != nil {
		return "", Err
	}
	if securefs.SyncDirectory(dst) != nil {
		return "", Err
	}
	ds := make([]string, 0, len(dirs))
	for d := range dirs {
		ds = append(ds, d)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ds)))
	for _, d := range ds {
		if e = dst.Chmod(d, 0500); e != nil {
			return "", Err
		}
	}
	if e = dst.Chmod(".", 0500); e != nil {
		return "", Err
	}
	return digest(manifest), nil
}
func write(r *os.Root, p string, b []byte) error {
	f, e := securefs.OpenRootFile(r, p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if e != nil {
		return Err
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil || ce != nil {
		return Err
	}
	return nil
}

// Snapshot holds a validated copy of the exact reviewed input. Returned file
// bytes are copied so a caller cannot mutate the baseline used for patching.
type Snapshot struct {
	manifest Manifest
	files    map[string][]byte
}

func Load(snapshot, expected string) (*Snapshot, error) {
	return load(snapshot, expected, nil)
}

// LoadProjected requires the owner's separately supplied public authority and
// the distinct signed V2 projection. A legacy snapshot cannot be upgraded by
// changing its version or supplying a project-controlled signature.
func LoadProjected(snapshot, expected string, public ed25519.PublicKey) (*Snapshot, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, Err
	}
	return load(snapshot, expected, public)
}
func load(snapshot, expected string, public ed25519.PublicKey) (*Snapshot, error) {
	base, e := os.OpenRoot(snapshot)
	if e != nil {
		return nil, Err
	}
	defer base.Close()
	mb, e := read(base, manifestName)
	if e != nil || digest(mb) != expected {
		return nil, Err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(mb))
	dec.DisallowUnknownFields()
	version := 1
	if public != nil {
		version = 2
	}
	if dec.Decode(&m) != nil || m.Version != version || len(m.Files) == 0 || len(m.Files) > 128 {
		return nil, Err
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, mb) {
		return nil, Err
	}
	if public != nil {
		sig, e := read(base, attestationName)
		if e != nil || !ed25519.Verify(public, append([]byte("ANV-PROJECTION-1\n"), mb...), sig) {
			return nil, Err
		}
	}
	out := &Snapshot{manifest: m, files: map[string][]byte{}}
	total := 0
	for i, f := range m.Files {
		if !valid(f.Path) || (i > 0 && m.Files[i-1].Path >= f.Path) {
			return nil, Err
		}
		old, e := read(base, f.Path)
		if e != nil || digest(old) != f.SHA256 || !text(old) || (f.Path == ".anv" && !references(old)) {
			return nil, Err
		}
		total += len(old)
		if total > 16*maxFile {
			return nil, Err
		}
		out.files[f.Path] = old
	}
	return out, nil
}
func (s *Snapshot) Files() map[string][]byte {
	out := make(map[string][]byte, len(s.files))
	for p, b := range s.files {
		out[p] = bytes.Clone(b)
	}
	return out
}

// Patch accepts exactly the reviewed paths. New paths, deletions, non-text and
// literal values in public .anv are rejected before any output is returned.
func (s *Snapshot) Patch(edits map[string][]byte) ([]byte, error) {
	if len(edits) != len(s.files) {
		return nil, Err
	}
	var patch bytes.Buffer
	total := 0
	for _, f := range s.manifest.Files {
		old := s.files[f.Path]
		new, ok := edits[f.Path]
		if !ok || len(new) > maxFile || !text(new) || (f.Path == ".anv" && !references(new)) {
			return nil, Err
		}
		total += len(new)
		if total > 16*maxFile {
			return nil, Err
		}
		if bytes.Equal(old, new) {
			continue
		}
		fmt.Fprintf(&patch, "--- a/%s\n+++ b/%s\n", f.Path, f.Path)
		a, b := bytes.Count(old, []byte{'\n'}), bytes.Count(new, []byte{'\n'})
		as, bs := 1, 1
		if a == 0 {
			as = 0
		}
		if b == 0 {
			bs = 0
		}
		fmt.Fprintf(&patch, "@@ -%d,%d +%d,%d @@\n", as, a, bs, b)
		if len(old) > 0 {
			for _, line := range strings.Split(strings.TrimSuffix(string(old), "\n"), "\n") {
				fmt.Fprintf(&patch, "-%s\n", line)
			}
		}
		if len(new) > 0 {
			for _, line := range strings.Split(strings.TrimSuffix(string(new), "\n"), "\n") {
				fmt.Fprintf(&patch, "+%s\n", line)
			}
		}
	}
	return patch.Bytes(), nil
}

// Export compares separate edited copies against a verified snapshot. Only
// selected existing paths are permitted; no patch is applied automatically.
func Export(snapshot, modified, expected string) ([]byte, error) {
	baseline, e := Load(snapshot, expected)
	if e != nil {
		return nil, Err
	}
	mod, e := os.OpenRoot(modified)
	if e != nil {
		return nil, Err
	}
	defer mod.Close()
	if e = fs.WalkDir(mod.FS(), ".", func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return Err
		}
		if p == "." {
			return nil
		}
		if d.IsDir() {
			if !valid(p) {
				return Err
			}
			for f := range baseline.files {
				if strings.HasPrefix(f, p+"/") {
					return nil
				}
			}
			return Err
		}
		if _, ok := baseline.files[p]; !ok || !d.Type().IsRegular() {
			return Err
		}
		return nil
	}); e != nil {
		return nil, Err
	}
	edits := map[string][]byte{}
	for p := range baseline.files {
		b, e := read(mod, p)
		if e != nil {
			return nil, Err
		}
		edits[p] = b
	}
	return baseline.Patch(edits)
}

// The only hidden-path exception is the root public .anv. Require exactly the
// canonical inert references generated by import; comments and values are refused.
func references(b []byte) bool {
	m, e := dotenv.ParseLegacy(bytes.NewReader(b))
	if e != nil {
		return false
	}
	names := make([]string, 0, len(m))
	for n, v := range m {
		if v != "anv://"+n {
			return false
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var out strings.Builder
	for _, n := range names {
		out.WriteString(n + "=anv://" + n + "\n")
	}
	return out.String() == string(b)
}
