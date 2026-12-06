//go:build linux

package guard

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Only the disposable authenticated fixture calls this. This separately named
// synthetic kernel tree is NOT a strict captured container locator and cannot
// qualify provider cleanup, delayed actions or journal recovery. Its only task
// is an independently spawned sleep with clean env and no project/source/auth.
func proveRetirementTreeControls(t *testing.T, ctx context.Context, a *podmanAPI, original retirementLocator) map[string]bool {
	t.Helper()
	base := "/sys/fs/cgroup/libpod_parent/anv-retirement-" + original.Binding.Transaction
	leaf := base + "/libpod-" + original.CID
	child := leaf + "/synthetic-child"
	removeOnExit := func(path string) {
		if e := os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
			t.Errorf("synthetic native cgroup cleanup unresolved: %v", e)
		}
	}
	if e := os.Mkdir(base, 0755); e != nil {
		t.Fatal("exclusive synthetic cgroup ancestry", e)
	}
	defer removeOnExit(base)
	if e := os.Mkdir(leaf, 0755); e != nil {
		t.Fatal("exclusive synthetic cgroup leaf", e)
	}
	defer removeOnExit(leaf)
	if e := os.Mkdir(child, 0755); e != nil {
		t.Fatal("exclusive synthetic cgroup descendant", e)
	}
	defer removeOnExit(child)
	seed := original
	seed.Init.Cgroup = "/libpod_parent/anv-retirement-" + original.Binding.Transaction + "/libpod-" + original.CID
	tree, e := openRetirementTree(seed, true)
	if e != nil {
		t.Fatal("synthetic native cgroup identities", e)
	}
	defer tree.close() // retains original identities through rmdir/replacements
	locator := tree.stamp
	c := exec.Command("/bin/sleep", "60")
	c.Env = []string{"PATH=/usr/bin:/bin"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	if e := c.Start(); e != nil {
		t.Fatal("dedicated synthetic descendant task", e)
	}
	joined := false
	defer func() {
		if !joined {
			c.Process.Kill()
			c.Wait()
		}
	}()
	if e := os.WriteFile(child+"/cgroup.procs", []byte(strconv.Itoa(c.Process.Pid)), 0600); e != nil {
		t.Fatal("move only own synthetic child to own control subtree", e)
	}
	procs, e := retirementRead(tree.files[len(tree.files)-1], "cgroup.procs", unix.CGROUP2_SUPER_MAGIC, 4096)
	if e != nil || len(procs) != 0 {
		t.Fatal("direct leaf must be empty while descendant survives", e)
	}
	busy, e := observeRetirement(ctx, a, locator)
	if e != nil || !busy.InitRetired || busy.Domain != "populated" || busy.RetiredSnapshot {
		t.Fatal("recursive populated descendant refused", busy, e)
	}
	if e := c.Process.Kill(); e != nil {
		t.Fatal("terminate only own synthetic child", e)
	}
	c.Wait()
	joined = true
	empty, e := observeRetirement(ctx, a, locator)
	if e != nil || !empty.InitRetired || empty.Domain != "empty" || !empty.RetiredSnapshot {
		t.Fatal("synthetic whole domain empty", empty, e)
	}
	if os.Remove(child) != nil || os.Remove(leaf) != nil {
		t.Fatal("remove only own empty synthetic child/leaf dirs")
	}
	absent, e := observeRetirement(ctx, a, locator)
	if e != nil || absent.Domain != "absent" || !absent.RetiredSnapshot {
		t.Fatal("exact final synthetic leaf absence", absent, e)
	}
	if e := os.Mkdir(leaf, 0755); e != nil {
		t.Fatal("synthetic replaced leaf", e)
	}
	if _, e := observeRetirement(ctx, a, locator); e == nil {
		t.Fatal("replaced native leaf accepted")
	}
	if os.Remove(leaf) != nil || os.Remove(base) != nil {
		t.Fatal("remove only own replacement leaf/ancestor dirs")
	}
	if _, e := observeRetirement(ctx, a, locator); e == nil {
		t.Fatal("missing native ancestor became leaf absence")
	}
	if e := os.Mkdir(base, 0755); e != nil {
		t.Fatal("synthetic replaced ancestry", e)
	}
	if _, e := observeRetirement(ctx, a, locator); e == nil {
		t.Fatal("replaced native ancestor became leaf absence")
	}
	if e := os.Remove(base); e != nil {
		t.Fatal("exact final synthetic cgroup tree cleanup", e)
	}
	return map[string]bool{"separate_synthetic_tree_not_captured_container": true, "direct_empty_but_descendant_populated_refused": true, "whole_domain_empty_snapshot": true, "exact_final_leaf_absence_snapshot": true, "replaced_leaf_refused": true, "missing_ancestor_refused": true, "replaced_ancestor_refused": true, "exact_synthetic_tree_cleanup": true}
}

func TestRetirementNativeKnownChildAndNoFollow(t *testing.T) {
	// Only this test's own child is terminated. This is native procfs coverage,
	// not a substitute for actual Podman domain/ancestry retirement acceptance.
	c := exec.Command("/bin/sleep", "60")
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	r, e := kernelRoot("/proc/"+strconv.Itoa(c.Process.Pid), unix.PROC_SUPER_MAGIC)
	if e != nil {
		t.Fatal(e)
	}
	birth, e := kernelBirth(r, c.Process.Pid)
	r.Close()
	if e != nil {
		t.Fatal(e)
	}
	i := kernelIdentity{PID: c.Process.Pid, Birth: birth}
	if retired, e := retirementInit(i); e != nil || retired {
		t.Fatal("own known live child", retired, e)
	}
	if e := c.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	c.Wait()
	if retired, e := retirementInit(i); e != nil || !retired {
		t.Fatal("own known retired child", retired, e)
	}

	dir := t.TempDir()
	if os.Mkdir(filepath.Join(dir, "node"), 0700) != nil || os.Symlink("node", filepath.Join(dir, "alias")) != nil {
		t.Fatal("synthetic directory fixture")
	}
	root, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	for _, path := range []string{"alias", "../", "/proc"} {
		if f, e := retirementDirectory(root, path); e == nil {
			f.Close()
			t.Fatal("symlink/escape accepted", path)
		}
	}
	if _, e := retirementDirectory(root, "missing"); e != unix.ENOENT {
		t.Fatal("missing-name errno lost", e)
	}
	node, e := retirementDirectory(root, "node")
	if e != nil {
		t.Fatal(e)
	}
	defer node.Close()
	before, e := readDirIdentity(node)
	if e != nil {
		t.Fatal(e)
	}
	if os.Rename(filepath.Join(dir, "node"), filepath.Join(dir, "original")) != nil || os.Mkdir(filepath.Join(dir, "node"), 0700) != nil {
		t.Fatal("same-owner replacement control")
	}
	fresh, e := retirementDirectory(root, "node")
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	after, e := readDirIdentity(fresh)
	held, he := readDirIdentity(node)
	if e != nil || he != nil || before == after || held != before {
		t.Fatal("held/named replacement identities")
	}
	if _, e := retirementMount(root); e == nil {
		t.Fatal("ordinary filesystem accepted as cgroup2")
	}
	if os.WriteFile(filepath.Join(dir, "stat"), retirementTestStat(42, "S", "12345"), 0600) != nil {
		t.Fatal("synthetic metadata")
	}
	if _, e := retirementRead(root, "stat", unix.PROC_SUPER_MAGIC, 16384); e == nil {
		t.Fatal("ordinary file accepted as native proc metadata")
	}
}
