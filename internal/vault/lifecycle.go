package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/dotenv"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

// Public reconstructs inert references, never values, after a public-file failure.
func Public(r *os.Root, key []byte) (string, error) {
	names, e := Names(r, key)
	if e != nil {
		return "", Err
	}
	return publicNames(names), nil
}
func publicNames(names []string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + "=anv://" + n + "\n")
	}
	return b.String()
}

// Backup creates a private ciphertext-only snapshot after validating the key.
// Unlock/signing keys and approvals are never bundled; originals are unchanged.
func Backup(r *os.Root, key []byte, dest string) error {
	b, e := read(r, "vault.bin")
	if e != nil {
		return Err
	}
	if _, e = document(key, b); e != nil {
		return Err
	}
	if securefs.MkdirPrivate(dest) != nil {
		return Err
	}
	backup, e := PrivateRoot(dest)
	if e != nil {
		return Err
	}
	defer backup.Close()
	return privateWrite(backup, "backup.bin", b)
}

// Generation rotates/restores into a new private directory and fresh authority.
// Old approvals cannot authorize this generation. Originals remain, not revoked.
func Generation(r *os.Root, oldKey, newKey []byte, dest string, backup bool) (string, error) {
	if len(oldKey) != 32 || len(newKey) != 32 || bytes.Equal(oldKey, newKey) {
		return "", Err
	}
	name := "vault.bin"
	if backup {
		name = "backup.bin"
	}
	b, e := read(r, name)
	if e != nil {
		return "", Err
	}
	m, e := document(oldKey, b)
	if e != nil || dotenv.Validate(m) != nil {
		return "", Err
	}
	canonical, e := json.Marshal(m)
	if e != nil || len(canonical) > 1048576 {
		return "", Err
	}
	defer clear(canonical)
	encrypted, e := sealFormat(newKey, canonical, documentHeader)
	if e != nil {
		return "", Err
	}
	if securefs.MkdirPrivate(dest) != nil {
		return "", Err
	}
	result, e := PrivateRoot(dest)
	if e != nil {
		return "", Err
	}
	defer result.Close()
	if e = privateWrite(result, "vault.bin", encrypted); e != nil {
		return "", Err
	}
	if e = InitOwner(result); e != nil {
		return "", Err
	}
	return publicNames(sorted(m)), nil
}
