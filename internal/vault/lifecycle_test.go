package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBackupRotationRecoveryAndApprovalInvalidation(t *testing.T) {
	r := root(t)
	key, newKey, recoveredKey := bytes.Repeat([]byte{23}, 32), bytes.Repeat([]byte{24}, 32), bytes.Repeat([]byte{25}, 32)
	if _, e := Import(r, key, []byte("A=\"synthetic\\nmultiline\"\n")); e != nil {
		t.Fatal(e)
	}
	if e := InitOwner(r); e != nil {
		t.Fatal(e)
	}
	original, e := read(r, "vault.bin")
	if e != nil {
		t.Fatal(e)
	}
	plan := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"A"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("f", 64)}
	data, _ := json.Marshal(plan)
	digest := sha256.Sum256(data)
	sig, e := SignPlan(r, data, hex.EncodeToString(digest[:]))
	if e != nil {
		t.Fatal(e)
	}
	backupPath := filepath.Join(t.TempDir(), "backup")
	if e = Backup(r, key, backupPath); e != nil {
		t.Fatal(e)
	}
	backup, e := PrivateRoot(backupPath)
	if e != nil {
		t.Fatal(e)
	}
	defer backup.Close()
	stored, e := read(backup, "backup.bin")
	if e != nil || !bytes.Equal(stored, original) {
		t.Fatal("backup changed ciphertext")
	}
	rotatedPath := filepath.Join(t.TempDir(), "rotated")
	if refs, e := Generation(r, key, newKey, rotatedPath, false); e != nil || refs != "A=anv://A\n" {
		t.Fatal("rotation failed")
	}
	recoveredPath := filepath.Join(t.TempDir(), "recovered")
	if _, e = Generation(backup, key, recoveredKey, recoveredPath, true); e != nil {
		t.Fatal(e)
	}
	for _, item := range []struct {
		path string
		key  []byte
	}{{rotatedPath, newKey}, {recoveredPath, recoveredKey}} {
		x, e := PrivateRoot(item.path)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Names(x, item.key); e != nil {
			t.Fatal(e)
		}
		if _, e = Names(x, key); e == nil {
			t.Fatal("old key unlocks new generation")
		}
		if _, e = Authorize(x, data, sig); e == nil {
			t.Fatal("old approval accepted after rotation/recovery")
		}
		b, e := read(x, "vault.bin")
		if e != nil {
			t.Fatal(e)
		}
		m, e := document(item.key, b)
		if e != nil || m["A"] != "synthetic\nmultiline" {
			t.Fatal("value changed")
		}
		x.Close()
	}
	after, e := read(r, "vault.bin")
	if e != nil || !bytes.Equal(after, original) {
		t.Fatal("original vault changed")
	}
	if _, e = Authorize(r, data, sig); e != nil {
		t.Fatal("preserved original authority changed")
	}
	if e = Backup(r, key, backupPath); e == nil {
		t.Fatal("backup overwritten")
	}
	if _, e = Generation(r, key, newKey, rotatedPath, false); e == nil {
		t.Fatal("rotation overwritten")
	}
}

func TestLifecycleWrongKeyAndNoOpRotationRefused(t *testing.T) {
	r := root(t)
	key := bytes.Repeat([]byte{27}, 32)
	if _, e := Import(r, key, []byte("A=synthetic\n")); e != nil {
		t.Fatal(e)
	}
	for _, keys := range [][2][]byte{{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)}, {key, key}} {
		path := filepath.Join(t.TempDir(), "new")
		if _, e := Generation(r, keys[0], keys[1], path, false); e == nil {
			t.Fatal("invalid rotation accepted")
		}
		if _, e := os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("failed validation created output")
		}
	}
}

func TestLegacyRotationCompatibilityIsExplicit(t *testing.T) {
	for _, input := range []string{"A=synthetic  \n", "A=one\na=two\n"} {
		r := root(t)
		key := bytes.Repeat([]byte{29}, 32)
		next := bytes.Repeat([]byte{30}, 32)
		b, e := seal(key, []byte(input))
		if e != nil {
			t.Fatal(e)
		}
		if e = privateWrite(r, "vault.bin", b); e != nil {
			t.Fatal(e)
		}
		dest := filepath.Join(t.TempDir(), "generation")
		_, e = Generation(r, key, next, dest, false)
		if strings.Contains(input, "a=") {
			if e == nil {
				t.Fatal("case-colliding legacy names silently converted")
			}
			if _, e = os.Stat(dest); !os.IsNotExist(e) {
				t.Fatal("rejected conversion created destination")
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		x, e := PrivateRoot(dest)
		if e != nil {
			t.Fatal(e)
		}
		data, e := read(x, "vault.bin")
		if e != nil {
			t.Fatal(e)
		}
		m, e := document(next, data)
		x.Close()
		if e != nil || m["A"] != "synthetic  " {
			t.Fatal("legacy trailing bytes changed during rotation")
		}
	}
}
