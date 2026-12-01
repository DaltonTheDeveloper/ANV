package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
	b, _, archive, e := loadGeneration(r, key, false)
	if e != nil {
		return Err
	}
	if archive != nil {
		defer clear(archive.Raw)
		if migrationDestination(archive, dest) != nil {
			return Err
		}
	}
	if securefs.MkdirPrivate(dest) != nil {
		return Err
	}
	backup, e := PrivateRoot(dest)
	if e != nil {
		return Err
	}
	defer backup.Close()
	if privateWrite(backup, "backup.bin", b) != nil {
		return Err
	}
	if archive == nil {
		return nil
	}
	enc, e := readBounded(r, "original.bin", 2<<20)
	if e != nil || privateWrite(backup, "original.bin", enc) != nil {
		return Err
	}
	if encryptedWrite(backup, key, "backup.complete", backupHeader, migrationRecord{hash(b), hash(enc), ""}) != nil {
		return Err
	}
	_, _, checked, e := loadGeneration(backup, key, true)
	if checked != nil {
		clear(checked.Raw)
	}
	return e
}

// Generation rotates/restores into a new private directory and fresh authority.
// Old approvals cannot authorize this generation. Originals remain, not revoked.
func Generation(r *os.Root, oldKey, newKey []byte, dest string, backup bool) (string, error) {
	if len(oldKey) != 32 || len(newKey) != 32 || bytes.Equal(oldKey, newKey) {
		return "", Err
	}
	_, m, archive, e := loadGeneration(r, oldKey, backup)
	if e != nil || dotenv.Validate(m) != nil {
		return "", Err
	}
	if archive != nil {
		defer clear(archive.Raw)
		if migrationDestination(archive, dest) != nil {
			return "", Err
		}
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
	if archive != nil {
		if writeMigrated(result, newKey, m, archive) != nil || completeMigration(result, newKey) != nil {
			return "", Err
		}
		return publicNames(sorted(m)), nil
	}
	if e = privateWrite(result, "vault.bin", encrypted); e != nil {
		return "", Err
	}
	if e = InitOwner(result); e != nil {
		return "", Err
	}
	return publicNames(sorted(m)), nil
}

func migrationDestination(a *originalArchive, dest string) error {
	p, e := securefs.NewPath(dest)
	if e != nil {
		return Err
	}
	inside, e := securefs.BeneathIdentity(filepath.Dir(p), a.SourceIdentity)
	if e != nil || inside {
		return Err
	}
	return nil
}
