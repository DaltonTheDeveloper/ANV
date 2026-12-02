//go:build linux

package guard

import (
	"bytes"
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Only the root source-free observation calls this, with its own fixed-sleep
// container frozen and original handles held. No agent receives this fixture.
func reviewedPropagationControl(t *testing.T, ctx context.Context, native *nativeChangesSession) map[string]any {
	t.Helper()
	if native.current(ctx, true) != nil {
		t.Fatal("original propagation positive before synthetic fault")
	}
	result := map[string]any{"guest_propagation": native.guestPropagation}
	// These are changed-expectation controls, not live namespace remounts or
	// product recovery. Work never retries a failed current-state gate.
	original := native.guestPropagation
	native.guestPropagation = "unsupported-observer-expectation"
	changed := native.current(ctx, true)
	changedRefused := changed != nil && strings.Contains(changed.Error(), "original propagation continuity")
	native.guestPropagation = original
	if !changedRefused || native.current(ctx, true) != nil {
		t.Fatal("original guest propagation continuity control")
	}
	result["changed_expectation_refused"] = true
	const child = "native-propagation-control"
	target := native.mountpoint + "/" + child
	created, mounted, attempted := false, false, false
	var cleanupErr error
	cleanup := func() error {
		if attempted {
			return cleanupErr
		}
		attempted = true
		if mounted {
			cleanupErr = unix.Unmount(target, 0)
			if cleanupErr != nil {
				return cleanupErr // No retry/adoption after an unknown outcome.
			}
			mounted = false
		}
		if created {
			cleanupErr = unix.Unlinkat(int(native.data.Fd()), child, unix.AT_REMOVEDIR)
		}
		return cleanupErr
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Error("owned synthetic child mount cleanup", err)
		}
	}()
	if err := unix.Mkdirat(int(native.data.Fd()), child, 0700); err != nil {
		t.Fatal("exclusive owned synthetic child directory", err)
	}
	created = true
	if err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=4096,mode=0700,uid=65534,gid=65534"); err != nil {
		t.Fatal("host-only synthetic memory-mount positive", err)
	}
	mounted = true
	const relative = child + "/marker.txt"
	marker := native.mountpoint + "/" + relative
	payload := []byte("synthetic propagation marker\n")
	f, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("owned marker create", err)
	}
	written, we := f.Write(payload)
	owner, ce := f.Chown(65534, 65534), f.Close()
	if we != nil || written != len(payload) || owner != nil || ce != nil {
		t.Fatal("complete owned marker write/owner/close")
	}
	actual, err := os.ReadFile(marker)
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatal("host mounted regular-file read positive", err)
	}
	var metadata unix.Stat_t
	if unix.Stat(marker, &metadata) != nil || metadata.Mode&unix.S_IFMT != unix.S_IFREG || metadata.Nlink != 1 || metadata.Uid != 65534 || metadata.Gid != 65534 {
		t.Fatal("valid regular owner marker positive")
	}
	guest, err := kernelRead(native.init, "mountinfo", 1<<20)
	if err != nil {
		t.Fatal("same original guest fault metadata", err)
	}
	guestChild := false
	for _, row := range strings.Split(string(guest), "\n") {
		fields := strings.Fields(row)
		if len(fields) >= 6 && fields[4] == "/work/"+child {
			guestChild = true
		}
	}
	slave := strings.HasPrefix(native.guestPropagation, "master:")
	if guestChild != slave {
		t.Fatal("actual host-to-guest propagation mechanism", slave, guestChild)
	}
	result["guest_child_observed"] = guestChild
	result["host_marker_read_positive"] = true
	guestFD, guestErr := changeOpen(native.guestData, relative, false, false)
	if slave {
		if guestErr != nil {
			t.Fatal("same original guest-view marker positive", guestErr)
		}
		held := os.NewFile(uintptr(guestFD), "owned-guest-view-marker")
		meta, err := frozenStat(held)
		if err != nil || meta.UID != 65534 || meta.GID != 65534 || meta.Device != uint64(metadata.Dev) || meta.Inode != metadata.Ino || meta.Size != int64(len(payload)) {
			held.Close()
			t.Fatal("same guest-view valid marker identity")
		}
		readFD, err := unix.Open("/proc/self/fd/"+strconv.Itoa(guestFD), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			held.Close()
			t.Fatal("owned guest-view marker read open", err)
		}
		reader := os.NewFile(uintptr(readFD), "owned-guest-view-marker-read")
		data, readErr := io.ReadAll(io.LimitReader(reader, int64(len(payload))+1))
		re, he := reader.Close(), held.Close()
		if readErr != nil || re != nil || he != nil || !bytes.Equal(data, payload) {
			t.Fatal("complete same original guest-view marker read")
		}
	} else if guestErr != unix.ENOENT {
		if guestErr == nil {
			unix.Close(guestFD)
		}
		t.Fatal("private guest unexpectedly saw host marker", guestErr)
	}
	result["guest_marker_visible"] = slave
	fd, crossing := changeOpen(native.data, relative, false, true)
	if crossing == nil {
		unix.Close(fd)
		t.Fatal("kernel crossing unexpectedly allowed")
	}
	if crossing != unix.EXDEV {
		t.Fatal("crossing control did not reach NO_XDEV", crossing)
	}
	data, present, err := readChangeCandidate(ctx, native.data, relative)
	if err == nil || data != nil || present {
		t.Fatal("child mount became candidate content or absence")
	}
	result["candidate_crossing_refused"] = true
	currentErr := native.current(ctx, true)
	if currentErr == nil || !strings.Contains(currentErr.Error(), "work child mount") {
		t.Fatal("child mount current-state refusal missing")
	}
	files, err := native.collect(ctx, []string{relative})
	if err == nil || files != nil {
		t.Fatal("child mount yielded a usable collected map")
	}
	result["current_and_collection_refused"] = true
	if err := cleanup(); err != nil {
		t.Fatal("owned synthetic child unmount/removal", err)
	}
	if native.current(ctx, true) != nil {
		t.Fatal("original state not restored after separate fixture cleanup")
	}
	result["original_state_restored"] = true
	return result
}
