package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/DaltonTheDeveloper/ANV/internal/dotenv"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const archiveHeader = "ANV-ORIGINAL-1\n"
const commitHeader = "ANV-MIGRATION-COMMIT-1\n"
const backupHeader = "ANV-MIGRATION-BACKUP-1\n"

type migratedDocument struct {
	Values        map[string]string `json:"values"`
	ArchiveSHA256 string            `json:"archive_sha256"`
}
type originalArchive struct {
	Version          int                `json:"version"`
	SourceOS         string             `json:"source_os"`
	SourceRoot       string             `json:"source_root"`
	SourceIdentity   string             `json:"source_identity"`
	OriginalRelative string             `json:"original_relative"`
	OriginalIdentity string             `json:"original_identity"`
	Raw              []byte             `json:"raw"`
	Originals        []archivedOriginal `json:"originals,omitempty"`
}
type migrationRecord struct {
	VaultSHA256     string `json:"vault_sha256"`
	ArchiveSHA256   string `json:"archive_sha256"`
	AuthoritySHA256 string `json:"authority_sha256"`
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func canonicalDecode(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil {
		return Err
	}
	c, e := json.Marshal(out)
	defer clear(c)
	if e != nil || !bytes.Equal(c, b) {
		return Err
	}
	return nil
}
func readBounded(r *os.Root, name string, limit int64) ([]byte, error) {
	f, e := securefs.OpenRootFile(r, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || fi.Size() > limit || !securefs.Private(f, false) {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, Err
	}
	return b, nil
}
func encryptedWrite(r *os.Root, key []byte, name, format string, value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return Err
	}
	defer clear(b)
	enc, e := sealFormat(key, b, format)
	if e != nil {
		return Err
	}
	return privateWrite(r, name, enc)
}

// migrationObjects authenticates the byte-exact original and its relationship
// to the parsed value map. It never returns original bytes to a CLI caller.
func migrationObjects(r *os.Root, key, vaultBytes []byte) (*originalArchive, []byte, error) {
	p, e := openFormat(key, vaultBytes, migratedHeader)
	if e != nil {
		return nil, nil, Err
	}
	defer clear(p)
	var d migratedDocument
	if canonicalDecode(p, &d) != nil || dotenv.Validate(d.Values) != nil {
		return nil, nil, Err
	}
	enc, e := readBounded(r, "original.bin", 2<<20)
	if e != nil || hash(enc) != d.ArchiveSHA256 {
		return nil, nil, Err
	}
	a, e := openFormat(key, enc, archiveHeader)
	if e != nil {
		return nil, nil, Err
	}
	defer clear(a)
	var archive originalArchive
	if canonicalDecode(a, &archive) != nil {
		archive.clear()
		return nil, nil, Err
	}
	fail := func() (*originalArchive, []byte, error) { archive.clear(); return nil, nil, Err }
	m, e := archive.values()
	if e != nil {
		return fail()
	}
	x, _ := json.Marshal(m)
	y, _ := json.Marshal(d.Values)
	defer clear(x)
	defer clear(y)
	if !bytes.Equal(x, y) {
		return fail()
	}
	return &archive, enc, nil
}

// V3 is never reinterpreted as a vault-only generation. Missing or corrupt
// archive/commit/authority is a refusal, including names-only and backup paths.
func loadGeneration(r *os.Root, key []byte, backup bool) ([]byte, map[string]string, *originalArchive, error) {
	name := "vault.bin"
	if backup {
		name = "backup.bin"
	}
	b, e := read(r, name)
	if e != nil {
		return nil, nil, nil, Err
	}
	if !bytes.HasPrefix(b, []byte(migratedHeader)) {
		// Clean legacy storage remains compatible. Reserved migration objects
		// mean a V3 transaction/backup was started here; never silently downgrade
		// a mistaken same-key legacy restore and discard its archived original.
		for _, reserved := range []string{"original.bin", "migration.complete", "backup.complete"} {
			if _, e := r.Lstat(reserved); !os.IsNotExist(e) {
				return nil, nil, nil, Err
			}
		}
		m, e := document(key, b)
		if e != nil {
			return nil, nil, nil, Err
		}
		return b, m, nil, nil
	}
	archive, encrypted, e := migrationObjects(r, key, b)
	if e != nil {
		return nil, nil, nil, Err
	}
	fail := func() ([]byte, map[string]string, *originalArchive, error) {
		archive.clear()
		return nil, nil, nil, Err
	}
	recordName, format := "migration.complete", commitHeader
	if backup {
		recordName, format = "backup.complete", backupHeader
	}
	raw, e := readBounded(r, recordName, 4096)
	if e != nil {
		return fail()
	}
	plain, e := openFormat(key, raw, format)
	if e != nil {
		return fail()
	}
	defer clear(plain)
	var record migrationRecord
	if canonicalDecode(plain, &record) != nil || record.VaultSHA256 != hash(b) || record.ArchiveSHA256 != hash(encrypted) {
		return fail()
	}
	if backup {
		if record.AuthoritySHA256 != "" {
			return fail()
		}
	} else {
		pub, e := read(r, "owner.pub")
		if e != nil || len(pub) != ed25519.PublicKeySize || record.AuthoritySHA256 != hash(pub) {
			return fail()
		}
	}
	m, e := archive.values()
	if e != nil {
		return fail()
	}
	return b, m, archive, nil
}

func completeMigration(r *os.Root, key []byte) error {
	b, e := read(r, "vault.bin")
	if e != nil {
		return Err
	}
	archive, enc, e := migrationObjects(r, key, b)
	if e != nil {
		return Err
	}
	defer archive.clear()
	pub, e := read(r, "owner.pub")
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return Err
	}
	return encryptedWrite(r, key, "migration.complete", commitHeader, migrationRecord{hash(b), hash(enc), hash(pub)})
}

func writeMigrated(r *os.Root, key []byte, values map[string]string, archive *originalArchive) error {
	if !archiveBounded(archive) {
		return Err
	}
	if encryptedWrite(r, key, "original.bin", archiveHeader, archive) != nil {
		return Err
	}
	enc, e := readBounded(r, "original.bin", 2<<20)
	if e != nil {
		return Err
	}
	d := migratedDocument{values, hash(enc)}
	p, e := json.Marshal(d)
	if e != nil || len(p) > 1<<20 {
		return Err
	}
	defer clear(p)
	b, e := sealFormat(key, p, migratedHeader)
	if e != nil || privateWrite(r, "vault.bin", b) != nil || InitOwner(r) != nil {
		return Err
	}
	// Do not declare completion until independent read-back authentication passes.
	a, _, e := migrationObjects(r, key, b)
	if e != nil {
		return Err
	}
	a.clear()
	return nil
}

// Migrate is copy-only: the original is never opened for write, renamed,
// permission-repaired, or removed. Private destination must be outside the
// entire explicitly declared source root, on supported private storage.
func Migrate(ctx context.Context, source, relative, dest, public string, key []byte) error {
	return migrate(ctx, source, relative, dest, public, key, nil)
}
func migrate(ctx context.Context, source, relative, dest, public string, key []byte, publish func(string, []byte) error) error {
	return migrateSet(ctx, source, []string{relative}, dest, public, key, publish)
}

// MigrateMany combines an explicit set without precedence, preserving every
// byte-exact original and excluding every original from owner projections.
func MigrateMany(ctx context.Context, source string, relatives []string, dest, public string, key []byte) error {
	if len(relatives) < 2 {
		return Err
	}
	return migrateSet(ctx, source, relatives, dest, public, key, nil)
}

func migrateSet(ctx context.Context, source string, relatives []string, dest, public string, key []byte, publish func(string, []byte) error) error {
	if len(key) != 32 || source == "" || ctx.Err() != nil || len(relatives) == 0 || len(relatives) > maxOriginals {
		return Err
	}
	relatives = append([]string(nil), relatives...)
	sort.Strings(relatives)
	source, e := securefs.CanonicalDirectory(source)
	if e != nil {
		return Err
	}
	src, e := os.OpenRoot(source)
	if e != nil {
		return Err
	}
	defer src.Close()
	sourceID, e := securefs.RootIdentity(src)
	if e != nil {
		return Err
	}
	dest, e = securefs.NewPath(dest)
	if e != nil {
		return Err
	}
	public, e = securefs.NewPath(public)
	if e != nil || public == dest {
		return Err
	}
	inside, e := securefs.BeneathIdentity(filepath.Dir(dest), sourceID)
	if e != nil || inside {
		return Err
	}
	inside, e = securefs.BeneathIdentity(filepath.Dir(public), sourceID)
	if e != nil || !inside {
		return Err
	}
	publicRoot, e := os.OpenRoot(filepath.Dir(public))
	if e != nil {
		return Err
	}
	defer publicRoot.Close()
	publicID, e := securefs.RootIdentity(publicRoot)
	if e != nil {
		return Err
	}
	if publish == nil {
		// Publish through the pinned parent, not a fresh path lookup that might
		// now name a replacement directory. Named identities are also rechecked.
		publish = func(_ string, b []byte) error { return publishReferences(publicRoot, filepath.Base(public), b) }
	}
	a := &originalArchive{Version: 2, SourceOS: runtime.GOOS, SourceRoot: source, SourceIdentity: sourceID}
	defer a.clear()
	total := 0
	for _, relative := range relatives {
		if ctx.Err() != nil {
			return Err
		}
		f, err := securefs.RelativeFile(src, relative)
		if err != nil {
			return Err
		}
		defer f.Close() // pin every original; sharing still permits owner changes
		id, err := securefs.Identity(f)
		if err != nil {
			return Err
		}
		raw, err := io.ReadAll(io.LimitReader(f, int64(maxOriginalBytes-total)+1))
		if err != nil || len(raw) > maxOriginalBytes-total {
			clear(raw)
			return Err
		}
		total += len(raw)
		a.Originals = append(a.Originals, archivedOriginal{relative, id, raw})
	}
	if len(a.Originals) == 1 {
		one := a.Originals[0]
		a.Version, a.OriginalRelative, a.OriginalIdentity, a.Raw, a.Originals = 1, one.Relative, one.Identity, one.Raw, nil
	}
	values, e := a.values()
	if e != nil || !archiveBounded(a) {
		return Err
	}
	// Refuse oversized canonical objects before creating a partial destination.
	canonical, e := json.Marshal(migratedDocument{values, string(bytes.Repeat([]byte{'0'}, 64))})
	if e != nil || len(canonical) > 1<<20 {
		clear(canonical)
		return Err
	}
	clear(canonical)
	if ctx.Err() != nil || securefs.MkdirPrivate(dest) != nil {
		return Err
	}
	r, e := PrivateRoot(dest)
	if e != nil {
		return Err
	}
	defer r.Close()
	if ctx.Err() != nil || writeMigrated(r, key, values, a) != nil {
		return Err
	}
	unchanged := func() bool {
		for _, binding := range []struct{ name, identity string }{{source, sourceID}, {filepath.Dir(public), publicID}} {
			named, e := os.OpenRoot(binding.name)
			if e != nil {
				return false
			}
			namedID, e := securefs.RootIdentity(named)
			named.Close()
			if e != nil || namedID != binding.identity {
				return false
			}
		}
		for _, original := range a.originals() {
			current, e := securefs.RelativeFile(src, original.Relative)
			if e != nil {
				return false
			}
			currentID, idErr := securefs.Identity(current)
			b, readErr := io.ReadAll(io.LimitReader(current, maxOriginalBytes+1))
			closeErr := current.Close()
			matches := idErr == nil && currentID == original.Identity && readErr == nil && closeErr == nil && bytes.Equal(b, original.Raw)
			clear(b)
			if !matches {
				return false
			}
		}
		return true
	}
	if ctx.Err() != nil || !unchanged() || publish(public, []byte(publicNames(sorted(values)))) != nil {
		return Err
	}
	if ctx.Err() != nil || !unchanged() || completeMigration(r, key) != nil {
		return Err
	}
	return nil
}

func publishReferences(r *os.Root, name string, b []byte) error {
	f, e := securefs.OpenRootFile(r, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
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
	return securefs.SyncDirectory(r)
}
