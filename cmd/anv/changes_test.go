package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func TestReviewedChangesCLIManualAndProjection(t *testing.T) {
	for _, project := range []bool{false, true} {
		name := "legacy"
		if project {
			name = "signed"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			t.Cleanup(func() {
				_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, e error) error {
					if e != nil {
						return e
					}
					mode := os.FileMode(0600)
					if d.IsDir() {
						mode = 0700
					}
					return os.Chmod(p, mode)
				})
			})
			source, edited := filepath.Join(base, "source"), filepath.Join(base, "edited")
			if os.Mkdir(source, 0700) != nil || os.Mkdir(edited, 0700) != nil {
				t.Fatal("fixture directories")
			}
			original := filepath.Join(source, "main.txt")
			if os.WriteFile(original, []byte("before\n"), 0600) != nil || os.WriteFile(filepath.Join(edited, "new.txt"), []byte("created\n"), 0600) != nil {
				t.Fatal("fixture bytes")
			}
			public, private, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			publicPath := filepath.Join(base, "owner.pub")
			if os.WriteFile(publicPath, public, 0600) != nil {
				t.Fatal("public authority")
			}
			snapshot := filepath.Join(base, "snapshot")
			var snapshotDigest string
			if project {
				// Signature/dispatch control only; migration exclusions remain
				// covered by the separate actual vault/projection suites.
				snapshotDigest, e = stage.CreateProjected(source, snapshot, []string{"main.txt"}, ptySyntheticProjection{private})
			} else {
				snapshotDigest, e = stage.Create(source, snapshot, []string{"main.txt"})
			}
			if e != nil {
				t.Fatal(e)
			}
			planFile, patchFile := filepath.Join(base, "change-plan.json"), filepath.Join(base, "review.patch")
			planArgs := []string{"change-plan", snapshot, snapshotDigest, planFile, "new.txt", "main.txt"}
			if project {
				planArgs = append([]string{"project-change-plan", publicPath}, planArgs[1:]...)
			}
			cancelled, cancel := context.WithCancel(context.Background())
			cancel()
			cancelPlan := append([]string{}, planArgs...)
			cancelPath := filepath.Join(base, "cancelled-plan.json")
			cancelPlan[len(cancelPlan)-3] = cancelPath
			if e := run(cancelled, cancelPlan, nil, &bytes.Buffer{}); !errors.Is(e, context.Canceled) {
				t.Fatal("cancelled plan command did not refuse", e)
			}
			if _, e := os.Stat(cancelPath); !os.IsNotExist(e) {
				t.Fatal("cancelled plan command published output")
			}
			input := bytes.NewReader([]byte("synthetic-key-must-not-be-read"))
			var out bytes.Buffer
			if e := run(context.Background(), planArgs, input, &out); e != nil {
				t.Fatal(e)
			}
			if input.Len() != len("synthetic-key-must-not-be-read") {
				t.Fatal("manual command consumed an unlock key")
			}
			planDigest := strings.TrimSpace(out.String())
			raw, e := os.ReadFile(planFile)
			if e != nil {
				t.Fatal(e)
			}
			h := sha256.Sum256(raw)
			if planDigest != hex.EncodeToString(h[:]) || !bytes.Contains(raw, []byte(`"mode_convention":"text-100644"`)) {
				t.Fatal("review digest/convention")
			}
			if run(context.Background(), planArgs, nil, &bytes.Buffer{}) == nil {
				t.Fatal("plan output overwritten")
			}
			exportArgs := []string{"export-changes", snapshot, edited, snapshotDigest, planFile, planDigest, patchFile}
			if project {
				exportArgs = append([]string{"project-export-changes", publicPath}, exportArgs[1:]...)
			}
			cancelExport := append([]string{}, exportArgs...)
			cancelPath = filepath.Join(base, "cancelled.patch")
			cancelExport[len(cancelExport)-1] = cancelPath
			if e := run(cancelled, cancelExport, nil, &bytes.Buffer{}); !errors.Is(e, context.Canceled) {
				t.Fatal("cancelled export command did not refuse", e)
			}
			if _, e := os.Stat(cancelPath); !os.IsNotExist(e) {
				t.Fatal("cancelled export command published output")
			}
			out.Reset()
			if e := run(context.Background(), exportArgs, nil, &out); e != nil {
				t.Fatal(e)
			}
			patch, e := os.ReadFile(patchFile)
			if e != nil || !bytes.Contains(patch, []byte("deleted file mode 100644")) || !bytes.Contains(patch, []byte("new file mode 100644")) {
				t.Fatal("create/delete patch missing", e)
			}
			if !strings.Contains(out.String(), "original modes unverified") {
				t.Fatal("mode convention was not disclosed")
			}
			if b, e := os.ReadFile(original); e != nil || string(b) != "before\n" {
				t.Fatal("manual export changed original")
			}
			if run(context.Background(), exportArgs, nil, &bytes.Buffer{}) == nil {
				t.Fatal("patch output overwritten")
			}
			if b, _ := os.ReadFile(patchFile); !bytes.Equal(b, patch) {
				t.Fatal("existing patch changed")
			}
			badOutput := filepath.Join(base, "refused.patch")
			bad := append([]string{}, exportArgs...)
			bad[len(bad)-1] = badOutput
			bad[len(bad)-2] = strings.Repeat("0", 64)
			if run(context.Background(), bad, nil, &bytes.Buffer{}) == nil {
				t.Fatal("wrong plan review digest accepted")
			}
			if _, e := os.Stat(badOutput); !os.IsNotExist(e) {
				t.Fatal("invalid plan produced patch")
			}
			// Generic test temp directories have platform/default-umask
			// permissions, not the owner's private-storage contract. Use the
			// same native initialization required by the public keygen flow.
			keyDir := filepath.Join(base, "keys")
			if e := run(context.Background(), []string{"vault-init", keyDir}, nil, &bytes.Buffer{}); e != nil {
				t.Fatal("initialize native private key fixture:", e)
			}
			key := filepath.Join(keyDir, "unlock.key")
			if e := run(context.Background(), []string{"keygen", key}, nil, &bytes.Buffer{}); e != nil {
				t.Fatal("generate native key fixture:", e)
			}
			bad = append([]string{}, exportArgs...)
			bad[len(bad)-1] = badOutput
			if run(context.Background(), append([]string{"--key-file", key}, bad...), nil, &bytes.Buffer{}) == nil {
				t.Fatal("manual command accepted unlock key")
			}
			if _, e := os.Stat(badOutput); !os.IsNotExist(e) {
				t.Fatal("key-bearing command created output")
			}
			if project {
				legacy := filepath.Join(base, "unsigned")
				legacyDigest, e := stage.Create(source, legacy, []string{"main.txt"})
				if e != nil {
					t.Fatal(e)
				}
				if run(context.Background(), []string{"project-change-plan", publicPath, legacy, legacyDigest, filepath.Join(base, "downgrade.json"), "-", "-"}, nil, &bytes.Buffer{}) == nil {
					t.Fatal("signed command accepted unsigned baseline")
				}
				wrong, _, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				wrongPath := filepath.Join(base, "wrong.pub")
				if os.WriteFile(wrongPath, wrong, 0600) != nil {
					t.Fatal("wrong signer fixture")
				}
				bad[1] = wrongPath
				if run(context.Background(), bad, nil, &bytes.Buffer{}) == nil {
					t.Fatal("wrong public authority accepted")
				}
			}
			if os.WriteFile(planFile, append(raw, '\n'), 0600) != nil {
				t.Fatal("tamper fixture")
			}
			bad = append([]string{}, exportArgs...)
			bad[len(bad)-1] = badOutput
			if run(context.Background(), bad, nil, &bytes.Buffer{}) == nil {
				t.Fatal("changed plan accepted")
			}
			if _, e := os.Stat(badOutput); !os.IsNotExist(e) {
				t.Fatal("changed authority produced output")
			}
		})
	}
}
