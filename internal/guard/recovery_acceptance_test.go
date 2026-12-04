package guard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRealDockerWorkspaceRecovery(t *testing.T) {
	image := os.Getenv("ANV_TEST_WORK_IMAGE")
	if image == "" {
		t.Skip("real synthetic workspace image required")
	}
	for _, fault := range []string{"control", "active", "wrong-engine", "foreign-label", "wrong-image", "wrong-cid", "wrong-volume-path", "lost-create-ack", "unresolved-create"} {
		t.Run(fault, func(t *testing.T) {
			ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
			defer stop()
			c := newDockerClient(t.TempDir())
			var random [16]byte
			if _, e := rand.Read(random[:]); e != nil {
				t.Fatal(e)
			}
			tx := hex.EncodeToString(random[:])
			name := "anv-" + tx
			volume := "anv-work-" + tx
			dir := filepath.Join(t.TempDir(), "runtime")
			if InitRuntimeState(dir) != nil {
				t.Fatal("state init")
			}
			j, e := newWorkJournal(ctx, dir, c, image, tx)
			if e != nil {
				t.Fatal("journal create")
			}
			closed := false
			defer func() {
				if !closed {
					j.close()
				}
			}()
			if c.command(ctx, "volume", "create", "--driver=local", "--label=org.anv.run="+tx, "--opt=type=tmpfs", "--opt=device=tmpfs", "--opt=o="+workTmpfs, volume).Run() != nil {
				t.Fatal("volume create")
			}
			var cid string
			defer func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if cid != "" {
					if c.command(cleanup, "rm", "--force", cid).Run() != nil {
						// A successful recovery already removed this exact synthetic ID.
						b, e := dockerOutput(cleanup, c, "container", "ls", "--all", "--no-trunc", "--filter=id="+cid, "--format={{.ID}}")
						if e != nil || strings.TrimSpace(string(b)) != "" {
							t.Error("fixture container cleanup")
						}
					}
				}
				present, e := listedDockerVolume(cleanup, c, tx)
				if e != nil {
					t.Error("fixture volume status")
				} else if present {
					if _, e := c.volume(cleanup, volume, tx); e != nil || c.command(cleanup, "volume", "rm", volume).Run() != nil {
						t.Error("fixture volume cleanup")
					}
				}
			}()
			mountpoint, e := c.volume(ctx, volume, tx)
			if e != nil || j.volume(mountpoint) != nil {
				t.Fatal("volume identity")
			}
			if fault != "unresolved-create" {
				a, e := c.workArgs(image, volume)
				if e != nil {
					t.Fatal(e)
				}
				label := tx
				if fault == "foreign-label" {
					label = "foreign"
				}
				i := len(a) - 2
				a = append(append(append([]string{}, a[:i]...), "--name="+name, "--label=org.anv.run="+label), a[i:]...)
				b, e := c.command(ctx, a...).Output()
				cid = strings.TrimSpace(string(b))
				if e != nil || !regexpContainerID(cid) {
					t.Fatal("synthetic container create")
				}
				if fault != "lost-create-ack" {
					if j.container(cid) != nil {
						t.Fatal("container record")
					}
				}
			}
			if fault == "active" {
				if RecoverWorkspace(ctx, dir, tx) == nil {
					t.Fatal("active operation recovered")
				}
				if _, e := c.command(ctx, "inspect", cid).Output(); e != nil {
					t.Fatal("active fixture removed")
				}
				return
			}
			j.close()
			closed = true
			// Owner-side synthetic record corruption; never daemon configuration.
			if fault == "wrong-engine" || fault == "wrong-image" {
				p := filepath.Join(dir, tx+".intent.json")
				b, _ := os.ReadFile(p)
				var v workIntent
				json.Unmarshal(b, &v)
				if fault == "wrong-engine" {
					v.Engine = strings.Repeat("0", 64)
				} else {
					v.Image = "sha256:" + strings.Repeat("0", 64)
				}
				b, _ = json.Marshal(v)
				if os.WriteFile(p, b, 0600) != nil {
					t.Fatal("fault write")
				}
			}
			if fault == "wrong-cid" {
				if os.WriteFile(filepath.Join(dir, tx+".container"), []byte(strings.Repeat("0", 64)), 0600) != nil {
					t.Fatal("fault write")
				}
			}
			if fault == "wrong-volume-path" {
				if os.WriteFile(filepath.Join(dir, tx+".volume"), []byte("/unrelated-owner-path"), 0600) != nil {
					t.Fatal("fault write")
				}
			}
			e = RecoverWorkspace(ctx, dir, tx)
			if fault == "control" || fault == "lost-create-ack" {
				if e != nil {
					t.Fatal("real recovery control:", e)
				}
				if RecoverWorkspace(ctx, dir, tx) != nil {
					t.Fatal("idempotent real recovery")
				}
				if _, e := os.Stat(filepath.Join(dir, tx+".done")); e != nil {
					t.Fatal("missing completion record")
				}
			} else {
				if e == nil {
					t.Fatal("unsafe or unresolved recovery accepted")
				}
				if cid != "" {
					if _, e := c.command(ctx, "inspect", cid).Output(); e != nil {
						t.Fatal("refusal removed the container")
					}
				}
				if _, e := c.volume(ctx, volume, tx); e != nil {
					t.Fatal("refusal removed memory volume")
				}
				if _, e := os.Stat(filepath.Join(dir, tx+".done")); !os.IsNotExist(e) {
					t.Fatal("refusal marked complete")
				}
			}
		})
	}
}
