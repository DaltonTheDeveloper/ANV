// Package vault stores a single authenticated encrypted dotenv document.
// It deliberately exposes names, never values, to CLI callers.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/dotenv"
)

const header = "ANV-VAULT-1\n"
const documentHeader = "ANV-VAULT-2\n"
const migratedHeader = "ANV-VAULT-3\n"

var Err = errors.New("vault operation refused")

// Key reads exactly 32 random key bytes from a dedicated input stream. This is
// not a password KDF: owners must generate and protect a random 256-bit key.
func Key(r io.Reader) ([]byte, error) {
	k, e := io.ReadAll(io.LimitReader(r, 33))
	if e != nil || len(k) != 32 {
		return nil, Err
	}
	return k, nil
}
func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, Err
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, Err
	}
	return cipher.NewGCM(b)
}
func seal(key, plain []byte) ([]byte, error) {
	return sealFormat(key, plain, header)
}
func sealFormat(key, plain []byte, format string) ([]byte, error) {
	a, e := aead(key)
	if e != nil {
		return nil, Err
	}
	n := make([]byte, a.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return nil, Err
	}
	out := append([]byte(format), n...)
	return a.Seal(out, n, plain, []byte(format)), nil
}
func open(key, data []byte) ([]byte, error) {
	format := header
	if bytes.HasPrefix(data, []byte(documentHeader)) {
		format = documentHeader
	} else if bytes.HasPrefix(data, []byte(migratedHeader)) {
		format = migratedHeader
	}
	return openFormat(key, data, format)
}
func openFormat(key, data []byte, format string) ([]byte, error) {
	a, e := aead(key)
	if e != nil || len(data) < len(format)+a.NonceSize()+a.Overhead() || !bytes.HasPrefix(data, []byte(format)) {
		return nil, Err
	}
	n := data[len(format) : len(format)+a.NonceSize()]
	p, e := a.Open(nil, n, data[len(format)+a.NonceSize():], []byte(format))
	if e != nil {
		return nil, Err
	}
	return p, nil
}

func document(key, encrypted []byte) (map[string]string, error) {
	p, e := open(key, encrypted)
	if e != nil {
		return nil, Err
	}
	defer clear(p)
	if bytes.HasPrefix(encrypted, []byte(header)) {
		return dotenv.ParseLegacy(bytes.NewReader(p))
	}
	var m map[string]string
	if bytes.HasPrefix(encrypted, []byte(migratedHeader)) {
		// Migrated values require root-aware archive/commit verification. This
		// standalone legacy decoder must never bypass that protocol.
		return nil, Err
	}
	if json.Unmarshal(p, &m) != nil || dotenv.Validate(m) != nil {
		return nil, Err
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, p) {
		return nil, Err
	}
	return m, nil
}

// PrivateRoot pins an existing owner-private directory. Creation is explicit:
// this avoids accidentally placing a vault beneath a public default directory.
func PrivateRoot(path string) (*os.Root, error) {
	fi, e := os.Lstat(path)
	if e != nil || (!fi.IsDir() || fi.Mode()&os.ModeSymlink != 0) {
		return nil, Err
	}
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, Err
	}
	if !securefs.PrivateRoot(r) {
		r.Close()
		return nil, Err
	}
	return r, nil
}
func read(r *os.Root, name string) ([]byte, error) {
	f, e := securefs.OpenRootFile(r, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !securefs.Private(f, false) || fi.Size() > 1048704 {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, 1048705))
	if e != nil || len(b) > 1048704 {
		return nil, Err
	}
	return b, nil
}

// Import writes vault.bin once; it never replaces an existing vault or removes
// the source. Public references are returned only after durable encrypted save.
func Import(r *os.Root, key, plain []byte) (string, error) {
	m, e := dotenv.Parse(bytes.NewReader(plain))
	if e != nil {
		return "", Err
	}
	canonical, e := json.Marshal(m)
	if e != nil || len(canonical) > 1048576 {
		return "", Err
	}
	defer clear(canonical)
	enc, e := sealFormat(key, canonical, documentHeader)
	if e != nil {
		return "", Err
	}
	// Flush the newly created directory entry as well as the ciphertext, using
	// the same create-only durable write as owner keys and approval receipts.
	if e = privateWrite(r, "vault.bin", enc); e != nil {
		return "", Err
	}
	names := sorted(m)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + "=anv://" + n + "\n")
	}
	return b.String(), nil
}
func sorted(m map[string]string) []string {
	n := make([]string, 0, len(m))
	for k := range m {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}
func Names(r *os.Root, key []byte) ([]string, error) {
	_, m, archive, e := loadGeneration(r, key, false)
	if archive != nil {
		defer clear(archive.Raw)
	}
	if e != nil {
		return nil, Err
	}
	return sorted(m), nil
}

// InitOwner establishes a separate signing authority in owner-private storage.
// This directory and its keys must never be shared with the guarded agent.
func InitOwner(r *os.Root) error {
	public, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return Err
	}
	defer clear(private)
	if e = privateWrite(r, "owner.key", private); e != nil {
		return Err
	}
	return privateWrite(r, "owner.pub", public)
}
func privateWrite(r *os.Root, name string, b []byte) error {
	f, e := securefs.OpenRootFile(r, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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
	if securefs.SyncDirectory(r) != nil {
		return Err
	}
	return nil
}
func Authorize(r *os.Root, data, sig []byte) (approval.Verified, error) {
	b, e := read(r, "owner.pub")
	if e != nil {
		return approval.Verified{}, Err
	}
	v, e := approval.Verify(data, sig, ed25519.PublicKey(b), time.Now())
	if e != nil {
		return approval.Verified{}, Err
	}
	return v, nil
}

// Use consumes a valid approval once and passes only its selected keys to the
// trusted runtime. There is deliberately no CLI route to retrieve these values.
func Use(r *os.Root, key []byte, v approval.Verified, run func(map[string]string) error) error {
	if !v.Current(time.Now()) {
		return Err
	}
	_, m, archive, e := loadGeneration(r, key, false)
	if archive != nil {
		defer clear(archive.Raw)
	}
	if e != nil {
		return Err
	}
	selected := map[string]string{}
	for _, n := range v.Plan().Keys {
		value, ok := m[n]
		if !ok {
			return Err
		}
		selected[n] = value
	}
	if e = privateWrite(r, "used-"+v.Receipt(), []byte("consumed\n")); e != nil {
		return Err
	}
	return run(selected)
}

func SignPlan(r *os.Root, data []byte, expected string) ([]byte, error) {
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != expected {
		return nil, Err
	}
	private, e := signingPrivate(r)
	if e != nil {
		return nil, Err
	}
	defer clear(private)
	return approval.Sign(data, ed25519.PrivateKey(private), time.Now())
}

func signingPrivate(r *os.Root) ([]byte, error) {
	private, e := read(r, "owner.key")
	if e != nil || len(private) != ed25519.PrivateKeySize {
		clear(private)
		return nil, Err
	}
	// PrivateKey.Public returns the cached public half. Re-derive the complete
	// canonical key so a corrupted seed cannot produce success with a bad signature.
	canonical := ed25519.NewKeyFromSeed(private[:ed25519.SeedSize])
	defer clear(canonical)
	public, e := read(r, "owner.pub")
	if e != nil || !bytes.Equal(canonical, private) || !bytes.Equal(public, canonical[ed25519.SeedSize:]) {
		clear(private)
		return nil, Err
	}
	return private, nil
}
