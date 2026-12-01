package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/approval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func migratedFixture(t *testing.T, raw []byte) (string, string, *os.Root, []byte) {
	t.Helper()
	base := t.TempDir()
	source, dest := filepath.Join(base, "project"), filepath.Join(base, "private")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "config.env"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	key := bytes.Repeat([]byte{71}, 32)
	if e := Migrate(context.Background(), source, "config.env", dest, filepath.Join(source, ".anv"), key); e != nil {
		t.Fatal(e)
	}
	r, e := PrivateRoot(dest)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	return source, dest, r, key
}

func TestMigrationExactOriginalAndLifecycle(t *testing.T) {
	raw := []byte("\xef\xbb\xbf# original comment\r\nexport API_KEY = \"synthetic\\nmultiline\"\r\nOTHER='literal $OTHER'\r\n")
	source, _, r, key := migratedFixture(t, raw)
	original := filepath.Join(source, "config.env")
	f, e := securefs.OpenFile(original, os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	id, _ := securefs.Identity(f)
	before, _ := f.Stat()
	f.Close()
	b, m, archive, e := loadGeneration(r, key, false)
	if e != nil || !bytes.Equal(archive.Raw, raw) || m["API_KEY"] != "synthetic\nmultiline" || m["OTHER"] != "literal $OTHER" {
		t.Fatal("migration changed data")
	}
	clear(archive.Raw)
	if _, e := document(key, b); e == nil {
		t.Fatal("standalone decoder bypasses migration verification")
	}
	public, _ := os.ReadFile(filepath.Join(source, ".anv"))
	if string(public) != "API_KEY=anv://API_KEY\nOTHER=anv://OTHER\n" {
		t.Fatal("public data is not inert")
	}
	for _, name := range []string{"vault.bin", "original.bin", "migration.complete"} {
		enc, e := readBounded(r, name, 2<<20)
		if e != nil || bytes.Contains(enc, []byte("synthetic")) || bytes.Contains(enc, []byte("original comment")) {
			t.Fatal("plaintext data leaked")
		}
	}
	backupPath := filepath.Join(t.TempDir(), "backup")
	if e := Backup(r, key, backupPath); e != nil {
		t.Fatal(e)
	}
	backup, e := PrivateRoot(backupPath)
	if e != nil {
		t.Fatal(e)
	}
	defer backup.Close()
	entries, e := fs.ReadDir(backup.FS(), ".")
	if e != nil || len(entries) != 3 {
		t.Fatal("backup must contain only encrypted vault, archive, record")
	}
	for _, backupMode := range []bool{false, true} {
		input := r
		if backupMode {
			input = backup
		}
		dest := filepath.Join(t.TempDir(), "new-generation")
		next := bytes.Repeat([]byte{72}, 32)
		if _, e := Generation(input, key, next, dest, backupMode); e != nil {
			t.Fatal(e)
		}
		x, e := PrivateRoot(dest)
		if e != nil {
			t.Fatal(e)
		}
		_, values, restored, e := loadGeneration(x, next, false)
		if e != nil || !bytes.Equal(restored.Raw, raw) || values["API_KEY"] != m["API_KEY"] {
			t.Fatal("lifecycle lost exact original")
		}
		clear(restored.Raw)
		if _, e := Names(x, key); e == nil {
			t.Fatal("old key accepted")
		}
		oldPub, _ := read(r, "owner.pub")
		newPub, _ := read(x, "owner.pub")
		if bytes.Equal(oldPub, newPub) {
			t.Fatal("authority reused")
		}
		x.Close()
	}
	f, e = securefs.OpenFile(original, os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	afterID, _ := securefs.Identity(f)
	after, _ := f.Stat()
	afterRaw, _ := os.ReadFile(original)
	if id != afterID || !bytes.Equal(raw, afterRaw) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("original changed")
	}
}

func TestMigrationIncompleteCorruptAndWrongKeyRefuse(t *testing.T) {
	for _, name := range []string{"original.bin", "vault.bin", "migration.complete", "owner.pub"} {
		for _, remove := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/corrupt", true: "/missing"}[remove], func(t *testing.T) {
				_, _, r, key := migratedFixture(t, []byte("A=synthetic\n"))
				if remove {
					if e := r.Remove(name); e != nil {
						t.Fatal(e)
					}
				} else {
					b, e := read(r, name)
					if e != nil {
						t.Fatal(e)
					}
					b[len(b)-1] ^= 1
					if e := os.WriteFile(filepath.Join(r.Name(), name), b, 0600); e != nil {
						t.Fatal(e)
					}
				}
				if _, e := Names(r, key); e == nil {
					t.Fatal("corrupt/incomplete generation accepted")
				}
				if _, e := NewProjection(r, key); e == nil {
					t.Fatal("corrupt policy accepted")
				}
				if _, e := Public(r, key); e == nil {
					t.Fatal("corrupt refs accepted")
				}
				if e := Backup(r, key, filepath.Join(t.TempDir(), "backup")); e == nil {
					t.Fatal("corrupt backup accepted")
				}
				if _, e := Generation(r, key, bytes.Repeat([]byte{73}, 32), filepath.Join(t.TempDir(), "rotated"), false); e == nil {
					t.Fatal("corrupt rotation accepted")
				}
			})
		}
	}
	_, _, r, _ := migratedFixture(t, []byte("A=synthetic\n"))
	if _, e := Names(r, bytes.Repeat([]byte{1}, 32)); e == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestMigratedUseRequiresCompleteGenerationAndConsumesApprovalOnce(t *testing.T) {
	_, _, r, key := migratedFixture(t, []byte("A=synthetic-selected\nB=synthetic-unselected\n"))
	p := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"A"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("d", 64)}
	data, _ := json.Marshal(p)
	h := sha256.Sum256(data)
	sig, e := SignPlan(r, data, hex.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	v, e := Authorize(r, data, sig)
	if e != nil {
		t.Fatal(e)
	}
	commit, e := read(r, "migration.complete")
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Remove("migration.complete"); e != nil {
		t.Fatal(e)
	}
	called := false
	callback := func(values map[string]string) error {
		called = true
		if len(values) != 1 || values["A"] != "synthetic-selected" {
			t.Fatal("unexpected selected values")
		}
		return nil
	}
	if e = Use(r, key, v, callback); e == nil || called {
		t.Fatal("incomplete generation used")
	}
	if _, e = r.Stat("used-" + v.Receipt()); !os.IsNotExist(e) {
		t.Fatal("refused incomplete generation consumed receipt")
	}
	if e = privateWrite(r, "migration.complete", commit); e != nil {
		t.Fatal(e)
	}
	if e = Use(r, key, v, callback); e != nil || !called {
		t.Fatal("valid migrated use refused")
	}
	called = false
	if e = Use(r, key, v, callback); e == nil || called {
		t.Fatal("approval replay accepted")
	}
}

func TestMigrationPublicationFailureCancelAndSourceChangeRemainPending(t *testing.T) {
	for _, mode := range []string{"publication-error", "cancel", "changed-source", "replaced-source"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			source := filepath.Join(base, "project")
			dest := filepath.Join(base, "private")
			if e := os.Mkdir(source, 0700); e != nil {
				t.Fatal(e)
			}
			original := filepath.Join(source, "config.env")
			raw := []byte("A=synthetic\n")
			if e := os.WriteFile(original, raw, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			key := bytes.Repeat([]byte{74}, 32)
			e := migrate(ctx, source, "config.env", dest, filepath.Join(source, ".anv"), key, func(string, []byte) error {
				switch mode {
				case "publication-error":
					return errors.New("synthetic publication failure")
				case "cancel":
					cancel()
				case "changed-source":
					return os.WriteFile(original, []byte("A=changed\n"), 0600)
				case "replaced-source":
					if e := os.Rename(original, original+".retained"); e != nil {
						return e
					}
					return os.WriteFile(original, raw, 0600)
				}
				return nil
			})
			if e == nil {
				t.Fatal("incomplete migration reported success")
			}
			r, e := PrivateRoot(dest)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if _, e := r.Stat("migration.complete"); !os.IsNotExist(e) {
				t.Fatal("premature completion record")
			}
			if _, e := Names(r, key); e == nil {
				t.Fatal("pending generation usable")
			}
			retained, e := os.ReadFile(original)
			if e != nil {
				t.Fatal("source removed")
			}
			if mode != "changed-source" && !bytes.Equal(retained, raw) {
				t.Fatal("original changed")
			}
		})
	}
}

func TestMigrationGeometryAndExistingOutputRefuse(t *testing.T) {
	source, _, _, key := migratedFixture(t, []byte("A=synthetic\n"))
	for _, dest := range []string{filepath.Join(source, "private"), source} {
		if e := Migrate(context.Background(), source, "config.env", dest, filepath.Join(source, "new.anv"), key); e == nil {
			t.Fatal("overlapping private root accepted")
		}
	}
	for _, relative := range []string{"../config.env", "/config.env", "x/../config.env", "config.env:stream"} {
		if e := Migrate(context.Background(), source, relative, filepath.Join(t.TempDir(), "private"), filepath.Join(source, "new.anv"), key); e == nil {
			t.Fatal("invalid original path accepted")
		}
	}
	if e := Migrate(context.Background(), source, "config.env", filepath.Join(t.TempDir(), "private"), filepath.Join(source, ".anv"), key); e == nil {
		t.Fatal("existing public output replaced")
	}
}

func TestProjectionExclusionsAttestationAndNoLegacyFallback(t *testing.T) {
	raw := []byte("A=synthetic\n")
	source, private, r, key := migratedFixture(t, raw)
	if e := os.WriteFile(filepath.Join(source, "main.go"), []byte("package main\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "copied.env"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := NewProjection(r, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"config.env", "copied.env"} {
		if _, e := stage.CreateProjected(source, filepath.Join(t.TempDir(), "snapshot"), []string{name}, policy); e == nil {
			t.Fatal("original/copy projected")
		}
	}
	if e := os.Rename(filepath.Join(source, "config.env"), filepath.Join(source, "renamed.env")); e != nil {
		t.Fatal(e)
	}
	if _, e := stage.CreateProjected(source, filepath.Join(t.TempDir(), "snapshot"), []string{"renamed.env"}, policy); e == nil {
		t.Fatal("renamed original projected")
	}
	if e := os.WriteFile(filepath.Join(source, "config.env"), []byte("A=changed\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := stage.CreateProjected(source, filepath.Join(t.TempDir(), "snapshot"), []string{"config.env"}, policy); e == nil {
		t.Fatal("original path replacement projected")
	}
	if _, e := stage.CreateProjected(private, filepath.Join(t.TempDir(), "snapshot"), []string{"owner.key"}, policy); e == nil {
		t.Fatal("private root projected")
	}
	if _, e := stage.CreateProjected(source, filepath.Join(private, "snapshot"), []string{"main.go"}, policy); e == nil {
		t.Fatal("snapshot written inside private root")
	}
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	digest, e := stage.CreateProjected(source, snapshot, []string{"main.go", ".anv"}, policy)
	if e != nil {
		t.Fatal(e)
	}
	pub, _ := read(r, "owner.pub")
	loaded, e := stage.LoadProjected(snapshot, digest, pub)
	if e != nil || len(loaded.Files()) != 2 {
		t.Fatal("valid signed projection refused")
	}
	if _, e := stage.Load(snapshot, digest); e == nil {
		t.Fatal("legacy loader accepted projected version")
	}
	if _, e := stage.LoadProjected(snapshot, digest, bytes.Repeat([]byte{9}, 32)); e == nil {
		t.Fatal("wrong authority accepted")
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	legacyDigest, e := stage.Create(source, legacy, []string{"main.go"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.Chmod(legacy, 0700) })
	if _, e := stage.LoadProjected(legacy, legacyDigest, pub); e == nil {
		t.Fatal("legacy snapshot accepted by projected loader")
	}
	if e := os.Chmod(snapshot, 0700); e != nil {
		t.Fatal(e)
	}
	sigPath := filepath.Join(snapshot, "ANV-PROJECTION.sig")
	if e := os.Chmod(sigPath, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(sigPath, bytes.Repeat([]byte{0}, 64), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := stage.LoadProjected(snapshot, digest, pub); e == nil {
		t.Fatal("forged attestation accepted")
	}
}

func TestMixedLegacyAndMigrationStateRefused(t *testing.T) {
	_, _, migrated, key := migratedFixture(t, []byte("A=synthetic\n"))
	legacy := root(t)
	if _, e := Import(legacy, key, []byte("A=synthetic\n")); e != nil {
		t.Fatal(e)
	}
	b, e := read(legacy, "vault.bin")
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(migrated.Name(), "vault.bin"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Names(migrated, key); e == nil {
		t.Error("mixed legacy vault ignored migrated archive/commit")
	}
	if _, e := Generation(migrated, key, bytes.Repeat([]byte{83}, 32), filepath.Join(t.TempDir(), "generation"), false); e == nil {
		t.Error("mixed generation silently dropped archive")
	}
	if e := Backup(migrated, key, filepath.Join(t.TempDir(), "backup")); e == nil {
		t.Error("mixed backup silently dropped archive")
	}
	// Independently cover incomplete reserved objects in otherwise valid legacy
	// storage, and mistaken vault-only restores into a migrated backup directory.
	for _, name := range []string{"original.bin", "migration.complete", "backup.complete"} {
		r := root(t)
		if _, e := Import(r, key, []byte("A=synthetic\n")); e != nil {
			t.Fatal(e)
		}
		if e := privateWrite(r, name, []byte("incomplete synthetic object")); e != nil {
			t.Fatal(e)
		}
		if _, e := Names(r, key); e == nil {
			t.Errorf("legacy reader ignored %s", name)
		}
	}
	_, _, complete, _ := migratedFixture(t, []byte("A=synthetic\n"))
	backupPath := filepath.Join(t.TempDir(), "backup")
	if e := Backup(complete, key, backupPath); e != nil {
		t.Fatal(e)
	}
	backup, e := PrivateRoot(backupPath)
	if e != nil {
		t.Fatal(e)
	}
	defer backup.Close()
	if e := os.WriteFile(filepath.Join(backupPath, "backup.bin"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := Generation(backup, key, bytes.Repeat([]byte{84}, 32), filepath.Join(t.TempDir(), "recovered"), true); e == nil {
		t.Error("mixed backup recovery dropped original archive")
	}
}

func TestCorruptSigningSeedRefusedBeforeSnapshotPublication(t *testing.T) {
	source, _, r, key := migratedFixture(t, []byte("A=synthetic\n"))
	if e := os.WriteFile(filepath.Join(source, "main.txt"), []byte("reviewed source\n"), 0600); e != nil {
		t.Fatal(e)
	}
	private, e := read(r, "owner.key")
	if e != nil {
		t.Fatal(e)
	}
	private[0] ^= 1 // Keep cached public half intact, but invalidate its seed.
	if e := os.WriteFile(filepath.Join(r.Name(), "owner.key"), private, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := NewProjection(r, key)
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	t.Cleanup(func() { os.Chmod(snapshot, 0700) })
	if e == nil {
		if _, e := stage.CreateProjected(source, snapshot, []string{"main.txt"}, policy); e == nil {
			t.Error("corrupt seed reported successful snapshot")
		}
	}
	if _, e := os.Stat(snapshot); !os.IsNotExist(e) {
		t.Error("corrupt seed created snapshot output")
	}
	plan := approval.Plan{Version: 1, Image: "sha256:" + strings.Repeat("a", 64), Argv: []string{"/probe"}, Keys: []string{"A"}, Manifest: strings.Repeat("b", 64), Network: "none", Expires: time.Now().Add(time.Minute).Unix(), Nonce: strings.Repeat("e", 64)}
	data, _ := json.Marshal(plan)
	h := sha256.Sum256(data)
	if _, e := SignPlan(r, data, hex.EncodeToString(h[:])); e == nil {
		t.Error("corrupt signing seed reported successful approval")
	}
}

func TestMigrationNamedDirectoryReplacementCannotComplete(t *testing.T) {
	for _, replace := range []string{"source", "public-parent"} {
		t.Run(replace, func(t *testing.T) {
			base := t.TempDir()
			source := filepath.Join(base, "project")
			publicDir := filepath.Join(source, "public")
			if e := os.MkdirAll(publicDir, 0700); e != nil {
				t.Fatal(e)
			}
			raw := []byte("A=synthetic\n")
			original := filepath.Join(source, "config.env")
			if e := os.WriteFile(original, raw, 0600); e != nil {
				t.Fatal(e)
			}
			dest := filepath.Join(base, "private")
			key := bytes.Repeat([]byte{85}, 32)
			retained := source + "-retained"
			if replace == "public-parent" {
				retained = publicDir + "-retained"
			}
			renamed := false
			var renameErr error
			e := migrate(context.Background(), source, "config.env", dest, filepath.Join(publicDir, ".anv"), key, func(name string, b []byte) error {
				path := source
				if replace == "public-parent" {
					path = publicDir
				}
				if e := os.Rename(path, retained); e != nil {
					renameErr = e
					return e
				}
				renamed = true
				if e := os.MkdirAll(filepath.Dir(name), 0700); e != nil {
					return e
				}
				return os.WriteFile(name, b, 0644)
			})
			if e == nil {
				t.Error("migration completed after named directory replacement")
			}
			if _, e := os.Stat(filepath.Join(dest, "migration.complete")); !os.IsNotExist(e) {
				t.Error("replacement published completion")
			}
			if replace == "source" && renamed {
				original = filepath.Join(retained, "config.env")
			}
			if !renamed {
				if renameErr == nil {
					t.Fatal("directory replacement control did not run")
				}
				t.Logf("native OS refused rename while directory was pinned: %v", renameErr)
			}
			after, e := os.ReadFile(original)
			if e != nil || !bytes.Equal(after, raw) {
				t.Fatal("original lost or changed")
			}
		})
	}
}

func TestProjectionRefusesExactCurrentKeyMaterialCopies(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "project")
	dest := filepath.Join(base, "private")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "config.env"), []byte("A=synthetic\n"), 0600); e != nil {
		t.Fatal(e)
	}
	key := append(bytes.Repeat([]byte{'K'}, 31), '\n')
	if e := Migrate(context.Background(), source, "config.env", dest, filepath.Join(source, ".anv"), key); e != nil {
		t.Fatal(e)
	}
	r, e := PrivateRoot(dest)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	seed := append(bytes.Repeat([]byte{'S'}, 31), '\n')
	private := ed25519.NewKeyFromSeed(seed)
	// Owner-controlled synthetic fixture with a canonical text-shaped seed.
	if e := os.WriteFile(filepath.Join(dest, "owner.key"), private, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dest, "owner.pub"), private[32:], 0600); e != nil {
		t.Fatal(e)
	}
	if e := r.Remove("migration.complete"); e != nil {
		t.Fatal(e)
	}
	if e := completeMigration(r, key); e != nil {
		t.Fatal(e)
	}
	policy, e := NewProjection(r, key)
	if e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{"unlock.txt": key, "signing-seed.txt": seed, "signing-key.bin": private} {
		if e := os.WriteFile(filepath.Join(source, name), data, 0600); e != nil {
			t.Fatal(e)
		}
		f, e := securefs.OpenFile(filepath.Join(source, name), os.O_RDONLY, 0)
		if e != nil {
			t.Fatal(e)
		}
		if e := policy.Allow(name, f, data); e == nil {
			t.Errorf("private policy accepted %s", name)
		}
		f.Close()
		if name != "signing-key.bin" {
			snapshot := filepath.Join(t.TempDir(), "snapshot")
			t.Cleanup(func() { os.Chmod(snapshot, 0700) })
			if _, e := stage.CreateProjected(source, snapshot, []string{name}, policy); e == nil {
				t.Errorf("current key material projected: %s", name)
			}
		}
	}
}
