package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func retirementTestLocator() retirementLocator {
	cid := strings.Repeat("c", 64)
	dir := func(ino uint64) nativeDirIdentity { return nativeDirIdentity{Device: 7, Inode: ino, Mode: 0040755} }
	return retirementLocator{Domain: retirementDomain, Binding: v2TestBinding(), CID: cid, Init: kernelIdentity{PID: 42, Birth: "12345", Cgroup: "/libpod_parent/libpod-" + cid}, Root: dir(1), MountID: 25, Nodes: []retirementNode{{Relative: "libpod_parent", Identity: dir(2)}, {Relative: "libpod_parent/libpod-" + cid, Identity: dir(3)}}}
}
func TestRetirementCanonicalLocatorAndBounds(t *testing.T) {
	l := retirementTestLocator()
	raw, _ := json.Marshal(l)
	parsed, e := parseRetirementLocator(raw)
	again, _ := json.Marshal(parsed)
	if e != nil || !bytes.Equal(raw, again) {
		t.Fatal("canonical synthetic locator", e)
	}
	for _, raw := range [][]byte{nil, append(raw, '\n'), append(raw, []byte("{}")...), bytes.Replace(raw, []byte(`"pid":42`), []byte(`"pid":42,"pid":42`), 1), bytes.Replace(raw, []byte(`"pid":42`), []byte(`"pid":null`), 1), bytes.Replace(raw, []byte(`"pid":42`), []byte(`"PID":42`), 1), bytes.Replace(raw, []byte(`"pid":42`), []byte(`"unknown":42,"pid":42`), 1), bytes.Repeat([]byte(" "), retirementLimit+1)} {
		if _, e := parseRetirementLocator(raw); e == nil {
			t.Fatal("noncanonical/oversize locator accepted")
		}
	}
	mutations := map[string]func(*retirementLocator){
		"domain":          func(l *retirementLocator) { l.Domain += "x" },
		"binding":         func(l *retirementLocator) { l.Binding.Policy += "x" },
		"CID":             func(l *retirementLocator) { l.CID = strings.Repeat("d", 64) },
		"pid":             func(l *retirementLocator) { l.Init.PID = 1 },
		"birth-zero":      func(l *retirementLocator) { l.Init.Birth = "0" },
		"birth-canonical": func(l *retirementLocator) { l.Init.Birth = "0123" },
		"traversal":       func(l *retirementLocator) { l.Init.Cgroup = "/../libpod-" + l.CID },
		"depth": func(l *retirementLocator) {
			l.Init.Cgroup = "/" + strings.Repeat("a/", retirementDepth) + "libpod-" + l.CID
		},
		"missing-node":     func(l *retirementLocator) { l.Nodes = l.Nodes[:1] },
		"path":             func(l *retirementLocator) { l.Nodes[1].Relative = "other" },
		"zero-mount":       func(l *retirementLocator) { l.MountID = 0 },
		"root-owner":       func(l *retirementLocator) { l.Root.UID = 65534 },
		"root-writable":    func(l *retirementLocator) { l.Root.Mode |= 0020 },
		"root-special":     func(l *retirementLocator) { l.Root.Mode |= 01000 },
		"node-type":        func(l *retirementLocator) { l.Nodes[0].Identity.Mode = 0100755 },
		"node-owner":       func(l *retirementLocator) { l.Nodes[1].Identity.UID = 65534 },
		"node-writable":    func(l *retirementLocator) { l.Nodes[0].Identity.Mode |= 0002 },
		"node-inode":       func(l *retirementLocator) { l.Nodes[1].Identity.Inode = 0 },
		"node-device":      func(l *retirementLocator) { l.Nodes[1].Identity.Device++ },
		"duplicate-native": func(l *retirementLocator) { l.Nodes[1].Identity = l.Nodes[0].Identity },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			l := retirementTestLocator()
			mutate(&l)
			b, _ := json.Marshal(l)
			if l.valid() {
				t.Fatal("invalid locator structure")
			}
			if _, e := parseRetirementLocator(b); e == nil {
				t.Fatal("invalid locator accepted")
			}
		})
	}
	if _, e := observeRetirement(context.Background(), nil, l); e == nil {
		t.Fatal("metadata chose a service")
	}
	var w *podmanLifecycle
	if _, e := w.captureRetirement(context.Background(), nil, false); e == nil {
		t.Fatal("no live independently owned session")
	}
}

func retirementTestStat(pid int, state, birth string) []byte {
	f := make([]string, 20)
	for n := range f {
		f[n] = "0"
	}
	f[0], f[19] = state, birth
	return []byte(fmt.Sprintf("%d (synthetic ) comm) %s\n", pid, strings.Join(f, " ")))
}
func TestRetirementProcessBirthAndRecursiveEvents(t *testing.T) {
	for _, c := range []struct {
		state, birth string
		retired      bool
	}{{"R", "12345", false}, {"S", "12345", false}, {"T", "12345", false}, {"Z", "12345", true}, {"X", "12345", true}, {"x", "12345", true}, {"S", "12346", true}} {
		retired, e := retirementStat(retirementTestStat(42, c.state, c.birth), 42, "12345")
		if e != nil || retired != c.retired {
			t.Fatal("synthetic stat result", c, retired, e)
		}
	}
	for _, b := range [][]byte{nil, []byte("42 (x) S"), retirementTestStat(43, "S", "12345"), retirementTestStat(42, "?", "12345"), retirementTestStat(42, "SS", "12345"), retirementTestStat(42, "S", "0"), retirementTestStat(42, "S", "012345"), retirementTestStat(42, "S", "18446744073709551616"), bytes.Repeat([]byte("a"), 16385)} {
		if _, e := retirementStat(b, 42, "12345"); e == nil {
			t.Fatal("malformed stat accepted")
		}
	}
	for _, c := range []struct {
		raw   string
		empty bool
	}{{"populated 1\nfrozen 0\n", false}, {"populated 0\nfrozen 0\n", true}, {"frozen 1\npopulated 0\n", true}} {
		empty, e := retirementEvents([]byte(c.raw))
		if e != nil || empty != c.empty {
			t.Fatal("synthetic recursive events", e)
		}
	}
	for _, raw := range []string{"", "populated 0\n", "frozen 0\n", "populated 0\npopulated 0\nfrozen 0\n", "populated 2\nfrozen 0\n", "populated 0\nfrozen 0\nother 1\n", "populated 0\nfrozen 0\n\n", strings.Repeat("a", 4097)} {
		if _, e := retirementEvents([]byte(raw)); e == nil {
			t.Fatal("malformed events accepted")
		}
	}
}

func TestRetirementProcVisibilityMapping(t *testing.T) {
	valid := "23 21 0:5 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
	for _, raw := range []string{valid, strings.Replace(valid, "proc proc rw", "proc proc rw,hidepid=0", 1)} {
		if retirementProcMount([]byte(raw), "0:5") != nil {
			t.Fatal("synthetic full visible proc mapping refused")
		}
	}
	for _, raw := range []string{"", valid + valid, strings.Replace(valid, "0:5", "0:6", 1), strings.Replace(valid, "/ /proc", "/subset /proc", 1), strings.Replace(valid, "- proc", "- tmpfs", 1), strings.Replace(valid, "proc proc rw", "proc proc rw,hidepid=2", 1), strings.Replace(valid, "proc proc rw", "proc proc rw,hidepid=1", 1), strings.Replace(valid, "proc proc rw", "proc proc rw,hidepid=ptraceable", 1), strings.Replace(valid, "rw,nosuid", "rw,hidepid=2,nosuid", 1), strings.Replace(valid, "proc proc rw", "proc proc rw,hidepid=0,hidepid=0", 1), strings.Replace(valid, "/proc", "/other", 1)} {
		if retirementProcMount([]byte(raw), "0:5") == nil {
			t.Fatal("hidden/wrong/duplicate/missing proc mapping accepted", raw)
		}
	}
}
