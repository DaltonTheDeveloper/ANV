//go:build linux

package guard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOnlineNFTKernelRoundTrip(t *testing.T) {
	if os.Getenv("ANV_REQUIRE_ONLINE_NATIVE") != "1" {
		t.Skip("explicit root native online fixture required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("mandatory synthetic netns fixture is not root")
	}
	if os.Getenv("ANV_SYNTHETIC_ONLINE_NFT_NS") != "1" {
		parent, e := os.Readlink("/proc/self/ns/net")
		if e != nil {
			t.Fatal("original observer namespace")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOnlineNFTKernelRoundTrip$", "-test.count=1", "-test.v")
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "ANV_REQUIRE_ONLINE_NATIVE=1", "ANV_SYNTHETIC_ONLINE_NFT_NS=1", "ANV_SYNTHETIC_ONLINE_PARENT_NS=" + parent}
		command.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		command.WaitDelay = time.Second
		output := &boundedBuffer{limit: 262144, cancel: cancel}
		command.Stdout = output
		command.Stderr = output
		if e = command.Run(); e != nil || ctx.Err() != nil || output.exceeded {
			t.Fatalf("owned synthetic netns child failed; bounded synthetic output:\n%s", output.Bytes())
		}
		if !bytes.Contains(output.Bytes(), []byte("ANV_ONLINE_NFT_KERNEL_ROUNDTRIP_PASS")) {
			t.Fatal("synthetic child success marker missing")
		}
		t.Log("ANV_ONLINE_NFT_KERNEL_ROUNDTRIP_PASS")
		return
	}
	current, e := os.Readlink("/proc/self/ns/net")
	parent := os.Getenv("ANV_SYNTHETIC_ONLINE_PARENT_NS")
	parentPID := os.Getppid()
	if e != nil || !onlineSyntheticNamespaceMapping(parentPID, parent, current) {
		t.Fatal("new owned network namespace was not established")
	}
	tool, e := openOnlineTool("/usr/sbin/nft", "/usr/bin/nft")
	if e != nil {
		t.Fatal("fixed trusted nft prerequisite")
	}
	defer func() {
		if tool.file.Close() != nil {
			t.Error("synthetic nft handle close")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	policy := OnlinePolicy{OnlinePolicyKind, []OnlineDestination{{"anv.example", []string{"1.1.1.1"}, 443}}}
	table := "anv_online_synthetic_roundtrip"
	run := func(input []byte, args ...string) ([]byte, error) {
		if !tool.current() || !onlineSyntheticNamespaceMapping(parentPID, parent, current) {
			return nil, Err
		}
		command := exec.CommandContext(ctx, tool.name, args...)
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		command.Stdin = bytes.NewReader(input)
		out := &boundedBuffer{limit: 131072, cancel: cancel}
		stderr := &boundedBuffer{limit: 8192, cancel: cancel}
		command.Stdout = out
		command.Stderr = stderr
		e := command.Run()
		if e != nil {
			t.Logf("fixed public synthetic nft diagnostic only: %s", stderr.Bytes())
		}
		if e != nil || ctx.Err() != nil || out.exceeded || stderr.exceeded || !tool.current() || !onlineSyntheticNamespaceMapping(parentPID, parent, current) {
			return nil, Err
		}
		return out.Bytes(), nil
	}
	for _, shape := range []struct {
		name         string
		host, active bool
	}{{"guest", false, true}, {"host-blocked", true, false}, {"host-active", true, true}} {
		if _, e = run(onlineNftProgram(table, "unused", policy, shape.host, shape.active, false), "-j", "-f", "-"); e != nil {
			t.Fatal("production compiler synthetic namespace apply refused", shape.name)
		}
		raw, e := run(nil, "-j", "list", "table", "inet", table)
		if e != nil {
			t.Fatal("owned synthetic table readback", shape.name)
		}
		if validateOnlineNft(raw, table, "unused", policy, shape.host, shape.active) != nil {
			// This namespace/table contains only fixed public tuples and an
			// unused interface name; these are never actual host rules.
			t.Fatalf("production strict comparator refused fixed public synthetic %s table:\n%s", shape.name, raw)
		}
		if _, e = run(nil, "delete", "table", "inet", table); e != nil {
			t.Fatal("owned synthetic table removal", shape.name)
		}
		raw, e = run(nil, "-j", "list", "tables")
		if e != nil || !onlineTableAbsent(raw, table) {
			t.Fatal("synthetic table absence not observed", shape.name)
		}
	}
	t.Log("ANV_ONLINE_NFT_KERNEL_ROUNDTRIP_PASS")
}

func onlineSyntheticNamespaceMapping(parentPID int, parent, current string) bool {
	if parentPID <= 1 || os.Getppid() != parentPID || parent == "" || current == "" || parent == current || !strings.HasPrefix(current, "net:[") {
		return false
	}
	nativeParent, e := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", parentPID))
	actual, ae := os.Readlink("/proc/self/ns/net")
	return e == nil && ae == nil && nativeParent == parent && actual == current && actual != nativeParent
}

func TestOnlineSyntheticNamespaceRequiresNativeParent(t *testing.T) {
	current, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		t.Fatal("current native namespace")
	}
	if onlineSyntheticNamespaceMapping(os.Getppid(), "net:[fabricated-owner-value]", current) {
		t.Fatal("environment string granted namespace isolation")
	}
	if onlineSyntheticNamespaceMapping(os.Getppid(), current, current) {
		t.Fatal("same namespace was admitted")
	}
}

func TestOnlineToolTrustUsesNativeMetadata(t *testing.T) {
	tool, e := openOnlineTool("/usr/bin/true", "/bin/true")
	if e != nil || tool == nil || !tool.current() {
		t.Fatal("root-owned native metadata positive", e)
	}
	if tool.file.Close() != nil || tool.current() {
		t.Fatal("closed executable custody accepted")
	}
}

func TestOnlineUnknownAllocationClosesOnlyOwnedHandles(t *testing.T) {
	for _, mode := range []string{"network", "volume", "container"} {
		t.Run(mode, func(t *testing.T) {
			file, e := os.CreateTemp(t.TempDir(), "owned-proof-")
			if e != nil {
				t.Fatal(e)
			}
			fd := int(file.Fd())
			s := &onlineSession{netns: file}
			switch mode {
			case "network":
				s.networkAttempted = true
			case "volume":
				s.networkAcknowledged = true
				s.volumeAttempted = true
			case "container":
				s.networkAcknowledged = true
				s.volumeAcknowledged = true
				s.containerAttempted = true
			}
			if !s.unresolvedAllocation() || s.finish() == nil {
				t.Fatal("unknown allocation granted cleanup")
			}
			if _, e = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(e, unix.EBADF) {
				t.Fatal("owned proof handle not closed")
			}
			// Require an observed replacement of the released exact slot; never
			// overwrite a potentially unrelated live FD to manufacture reuse.
			other, e := os.CreateTemp(t.TempDir(), "replacement-")
			if e != nil {
				t.Fatal(e)
			}
			defer other.Close()
			if int(other.Fd()) != fd {
				t.Fatal("fixture did not observe exact released-slot reuse")
			}
			if s.finish() == nil {
				t.Fatal("sticky unknown refusal lost")
			}
			if _, e = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil {
				t.Fatal("repeat finish closed a foreign replacement")
			}
		})
	}
}
