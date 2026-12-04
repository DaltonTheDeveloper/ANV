package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func manyFixture(t *testing.T) (string, string, *os.Root, []byte, map[string][]byte) {
	t.Helper()
	base := t.TempDir()
	source, dest := filepath.Join(base, "project"), filepath.Join(base, "private")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	originals := map[string][]byte{"a.env": []byte("\xef\xbb\xbf# retained one\r\nA='synthetic one'\r\n"), "z.env": []byte("# retained two\nZ=\"synthetic\\nmultiline\"\n")}
	for name, raw := range originals {
		if e := os.WriteFile(filepath.Join(source, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	key := bytes.Repeat([]byte{81}, 32)
	if e := MigrateMany(context.Background(), source, []string{"z.env", "a.env"}, dest, filepath.Join(source, ".anv"), key); e != nil {
		t.Fatal(e)
	}
	r, e := PrivateRoot(dest)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	return source, dest, r, key, originals
}

func TestMigrationManyRetainsEveryOriginalThroughLifecycle(t *testing.T) {
	source, _, r, key, originals := manyFixture(t)
	check := func(root *os.Root, k []byte) {
		t.Helper()
		_, m, a, e := loadGeneration(root, k, false)
		if e != nil || a.Version != 2 || len(a.Originals) != 2 || m["A"] != "synthetic one" || m["Z"] != "synthetic\nmultiline" {
			t.Fatal("multi-original generation failed")
		}
		defer a.clear()
		for _, original := range a.Originals {
			if !bytes.Equal(original.Raw, originals[original.Relative]) {
				t.Fatal("archive changed original bytes")
			}
		}
		policy, e := NewProjection(root, k)
		if e != nil {
			t.Fatal(e)
		}
		for name, raw := range originals {
			copyName := "copy-" + name
			if e := os.WriteFile(filepath.Join(source, copyName), raw, 0600); e != nil {
				t.Fatal(e)
			}
			for _, selected := range []string{name, copyName} {
				if _, e := stage.CreateProjected(source, filepath.Join(t.TempDir(), "refused"), []string{selected}, policy); e == nil {
					t.Fatal("original or exact copy admitted", selected)
				}
			}
		}
		if e := os.WriteFile(filepath.Join(source, "safe.txt"), []byte("reviewed source\n"), 0600); e != nil {
			t.Fatal(e)
		}
		snapshot := filepath.Join(t.TempDir(), "safe")
		if _, e := stage.CreateProjected(source, snapshot, []string{"safe.txt", ".anv"}, policy); e != nil {
			t.Fatal("positive projection refused", e)
		}
		if e := os.Chmod(snapshot, 0700); e != nil {
			t.Fatal(e) // owner cleanup of this synthetic read-only snapshot only
		}
	}
	check(r, key)
	backupPath := filepath.Join(t.TempDir(), "backup")
	if e := Backup(r, key, backupPath); e != nil {
		t.Fatal(e)
	}
	backup, e := PrivateRoot(backupPath)
	if e != nil {
		t.Fatal(e)
	}
	defer backup.Close()
	for _, fromBackup := range []bool{false, true} {
		origin := r
		if fromBackup {
			origin = backup
		}
		newKey := bytes.Repeat([]byte{82}, 32)
		dest := filepath.Join(t.TempDir(), "new-generation")
		if _, e := Generation(origin, key, newKey, dest, fromBackup); e != nil {
			t.Fatal(e)
		}
		next, e := PrivateRoot(dest)
		if e != nil {
			t.Fatal(e)
		}
		check(next, newKey)
		if _, e := Names(next, key); e == nil {
			t.Fatal("old key admitted")
		}
		next.Close()
	}
	for name, raw := range originals {
		b, e := os.ReadFile(filepath.Join(source, name))
		if e != nil || !bytes.Equal(b, raw) {
			t.Fatal("source changed")
		}
	}
}

func TestMigrationManyConflictsRefuseBeforeOutputs(t *testing.T) {
	for _, mode := range []string{"duplicate-key", "casefold-key", "duplicate-path", "missing", "traversal", "single", "too-many", "total-size"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			source, dest := filepath.Join(base, "project"), filepath.Join(base, "private")
			if e := os.Mkdir(source, 0700); e != nil {
				t.Fatal(e)
			}
			a, b := []byte("A=synthetic\n"), []byte("B=synthetic\n")
			files := []string{"a.env", "b.env"}
			switch mode {
			case "duplicate-key":
				b = a
			case "casefold-key":
				b = []byte("a=synthetic\n")
			case "duplicate-path":
				files[1] = files[0]
			case "missing":
				files[1] = "missing.env"
			case "traversal":
				files[1] = "../b.env"
			case "single":
				files = files[:1]
			case "too-many":
				files = make([]string, maxOriginals+1)
			case "total-size":
				comment := append([]byte("#"), bytes.Repeat([]byte{'x'}, 600000)...)
				a = append(append(comment, '\n'), a...)
				b = append(append([]byte{}, comment...), append([]byte{'\n'}, b...)...)
			}
			for name, raw := range map[string][]byte{"a.env": a, "b.env": b} {
				if e := os.WriteFile(filepath.Join(source, name), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			public := filepath.Join(source, ".anv")
			if e := MigrateMany(context.Background(), source, files, dest, public, bytes.Repeat([]byte{83}, 32)); e == nil {
				t.Fatal("conflicting inputs accepted")
			}
			for _, path := range []string{dest, public} {
				if _, e := os.Stat(path); !os.IsNotExist(e) {
					t.Fatal("validation published output")
				}
			}
		})
	}
}

func TestMigrationManyAuthenticatedArchiveMutationsRefused(t *testing.T) {
	for _, mode := range []string{"version", "mixed-version", "legacy-raw", "order", "duplicate-id", "duplicate-name", "duplicate-key", "casefold-key", "one-original", "unknown-field", "invalid-utf8", "windows-fold"} {
		t.Run(mode, func(t *testing.T) {
			_, _, r, key, _ := manyFixture(t)
			_, values, a, e := loadGeneration(r, key, false)
			if e != nil {
				t.Fatal(e)
			}
			defer a.clear()
			switch mode {
			case "version":
				a.Version = 99
			case "mixed-version":
				a.Version = 1
			case "legacy-raw":
				a.Raw = []byte{}
			case "order":
				a.Originals[0], a.Originals[1] = a.Originals[1], a.Originals[0]
			case "duplicate-id":
				a.Originals[1].Identity = a.Originals[0].Identity
			case "duplicate-name":
				a.Originals[1].Relative = a.Originals[0].Relative
			case "duplicate-key":
				a.Originals[1].Raw = []byte("A=synthetic one\n")
			case "casefold-key":
				a.Originals[1].Raw = []byte("a=synthetic one\n")
			case "one-original":
				a.Originals = a.Originals[:1]
			case "invalid-utf8":
				a.Originals[1].Relative = "z-\xff.env"
				if _, e := a.values(); e == nil {
					t.Fatal("non-roundtrippable path accepted before serialization")
				}
				return
			case "windows-fold":
				a.SourceOS = "windows"
				a.Originals[0].Relative, a.Originals[1].Relative = "X.env", "x.env"
			}
			plain, e := json.Marshal(a)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "unknown-field" {
				plain = append(plain[:len(plain)-1], []byte(",\"unknown\":true}")...)
			}
			enc, _ := sealFormat(key, plain, archiveHeader)
			clear(plain)
			for _, name := range []string{"original.bin", "vault.bin", "migration.complete"} {
				if e := r.Remove(name); e != nil {
					t.Fatal(e)
				}
			}
			if e := privateWrite(r, "original.bin", enc); e != nil {
				t.Fatal(e)
			}
			if e := encryptedWrite(r, key, "vault.bin", migratedHeader, migratedDocument{values, hash(enc)}); e != nil {
				t.Fatal(e)
			}
			vaultBytes, _ := read(r, "vault.bin")
			pub, _ := read(r, "owner.pub")
			if e := encryptedWrite(r, key, "migration.complete", commitHeader, migrationRecord{hash(vaultBytes), hash(enc), hash(pub)}); e != nil {
				t.Fatal(e)
			}
			if _, e := Names(r, key); !errors.Is(e, Err) {
				t.Fatal("fully reauthenticated invalid archive admitted")
			}
		})
	}
}

func TestMigrationManyPublicationFailureRemainsPending(t *testing.T) {
	source, _, _, key, _ := manyFixture(t)
	for _, mode := range []string{"failure", "cancel", "second-original-changed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dest := filepath.Join(t.TempDir(), "pending")
			e := migrateSet(ctx, source, []string{"a.env", "z.env"}, dest, filepath.Join(source, mode+".anv"), key, func(string, []byte) error {
				if mode == "cancel" {
					cancel()
					return nil
				}
				if mode == "second-original-changed" {
					return os.WriteFile(filepath.Join(source, "z.env"), []byte("Z=changed\n"), 0600)
				}
				return errors.New("synthetic publication failure")
			})
			if e == nil {
				t.Fatal("failed transaction completed")
			}
			r, e := PrivateRoot(dest)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if _, e := r.Stat("migration.complete"); !os.IsNotExist(e) {
				t.Fatal("premature completion")
			}
			if _, e := Names(r, key); e == nil {
				t.Fatal("pending transaction usable")
			}
		})
	}
}

func TestMigrationManyInvalidUTF8PathRefusesBeforeOutputs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("actual invalid-byte filename fixture requires Linux; pure archive validation runs on all targets")
	}
	base := t.TempDir()
	source, dest := filepath.Join(base, "source"), filepath.Join(base, "private")
	if e := os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	for name, raw := range map[string]string{"a.env": "A=synthetic\n", "z-\xff.env": "Z=synthetic\n"} {
		if e := os.WriteFile(filepath.Join(source, name), []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
	}
	public := filepath.Join(source, ".anv")
	if e := MigrateMany(context.Background(), source, []string{"a.env", "z-\xff.env"}, dest, public, bytes.Repeat([]byte{86}, 32)); e == nil {
		t.Fatal("non-roundtrippable source name admitted")
	}
	for _, p := range []string{dest, public} {
		if _, e := os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("bad path created output")
		}
	}
}

func TestMigrationManyAllRawClearAndEncodedBound(t *testing.T) {
	one, two, legacy := []byte("one"), []byte("two"), []byte("legacy")
	a := &originalArchive{Version: 99, Raw: legacy, Originals: []archivedOriginal{{Raw: one}, {Raw: two}}}
	a.clear()
	if !bytes.Equal(one, make([]byte, len(one))) || !bytes.Equal(two, make([]byte, len(two))) || !bytes.Equal(legacy, make([]byte, len(legacy))) {
		t.Fatal("invalid/partial archive retains raw slices")
	}
	// Raw size alone cannot bound pathological metadata/JSON overhead.
	a = &originalArchive{SourceRoot: strings.Repeat("x", 2<<20)}
	if archiveBounded(a) {
		t.Fatal("oversized canonical archive accepted")
	}
}
