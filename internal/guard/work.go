package guard

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Work uses only a private memory filesystem. It cannot receive vault values or
// mount a host path. Trusted execution never enables this profile.
const workTmpfs = "rw,nosuid,nodev,exec,size=134217728,mode=0700,uid=65534,gid=65534"
const workHome = "HOME=/work/.anv-home"
const workTemp = "TMPDIR=/work/.anv-tmp"
const workFileLimit = 1 << 20

// WorkResult contains only selected file bytes and the coding program's status.
// Extra scratch files and caches are never exported to the host.
type WorkResult struct {
	Files    map[string][]byte
	ExitCode int
}

// WorkPTYResult exposes a guest status only after actual terminal proof. Docker's
// owner-ended terminal currently leaves it nil; the explicit Podman owner path
// supplies a verified status. Files require frozen export and exact cleanup.
// No guard failure returns a usable result.
type WorkPTYResult struct {
	Files           map[string][]byte
	GuestExitStatus *int
}

func workRefused(phase string) error { return fmt.Errorf("%w: %s", Err, phase) }

var ErrAgentExit = errors.New("agent exited unsuccessfully; review patch saved")

func workArgs(id, volume string) ([]string, error) {
	if !validWorkVolumeName(volume) {
		return nil, Err
	}
	a, e := Args(id, []string{"/bin/sleep", "3600"})
	if e != nil {
		return nil, e
	}
	for i, v := range a {
		if v == "--workdir=/" {
			a[i] = "--workdir=/work"
		}
	}
	index := len(a) - 2
	extra := []string{"--mount=type=volume,source=" + volume + ",target=/work,volume-nocopy", "--env=" + workHome, "--env=" + workTemp}
	return append(append(append([]string(nil), a[:index]...), extra...), a[index:]...), nil
}
func Work(ctx context.Context, id string, files map[string][]byte, argv []string, in io.Reader, out, stderr io.Writer) (result WorkResult, err error) {
	return WorkWithState(ctx, "", id, files, argv, in, out, stderr)
}

// WorkWithState optionally records nonsecret transaction identities in an
// explicitly initialized owner-private runtime state directory. Empty retains
// the historical nonpersistent workspace API. Neither path supplies vault data.
func WorkWithState(ctx context.Context, stateDir, id string, files map[string][]byte, argv []string, in io.Reader, out, stderr io.Writer) (result WorkResult, err error) {
	return workWithState(ctx, stateDir, id, files, argv, in, out, stderr, false)
}

func WorkPTYWithState(ctx context.Context, stateDir, id string, files map[string][]byte, argv []string, in io.Reader, out, stderr io.Writer) (WorkPTYResult, error) {
	r, e := workWithState(ctx, stateDir, id, files, argv, in, out, stderr, true)
	if e != nil {
		return WorkPTYResult{}, e
	}
	return WorkPTYResult{Files: r.Files}, nil
}

func workWithState(ctx context.Context, stateDir, id string, files map[string][]byte, argv []string, in io.Reader, out, stderr io.Writer, pty bool) (result WorkResult, err error) {
	return workWithOptions(ctx, stateDir, id, files, nil, argv, in, out, stderr, pty)
}

func workWithOptions(ctx context.Context, stateDir, id string, files map[string][]byte, candidates []string, argv []string, in io.Reader, out, stderr io.Writer, pty bool) (result WorkResult, err error) {
	return workWithRuntimeOptions(ctx, stateDir, id, files, candidates, argv, in, out, stderr, pty, nil)
}

func workWithRuntimeOptions(ctx context.Context, stateDir, id string, files map[string][]byte, candidates []string, argv []string, in io.Reader, out, stderr io.Writer, pty bool, online *onlineSession) (result WorkResult, err error) {
	if runtime.GOOS != "linux" || len(files) == 0 || len(files) > 128 || len(argv) == 0 || len(argv) > 128 || !strings.HasPrefix(argv[0], "/") {
		return result, Err
	}
	size := 0
	for _, a := range argv {
		size += len(a)
		if strings.ContainsRune(a, 0) {
			return result, Err
		}
	}
	if size > 16384 {
		return result, Err
	}
	var terminal *workTerminal
	if pty {
		var e error
		terminal, e = prepareWorkTerminal(in, out)
		if e != nil {
			return result, workRefused("PTY requires the foreground owner terminal on stdin and stdout")
		}
		// Registered before resource cleanup so final cleanup errors suppress
		// the result too. The normal path restores immediately after exec.
		defer func() {
			if terminal.finish() != nil {
				err = workRefused("owner terminal restoration")
			}
			if err != nil {
				result = WorkResult{}
			}
		}()
	}
	payload, e := workArchive(files)
	if e != nil {
		return result, Err
	}
	config, e := os.MkdirTemp("", "anv-work-client-")
	if e != nil {
		return result, Err
	}
	defer os.RemoveAll(config)
	client := newDockerClient(config)
	var native *nativeChangesSession
	closeNative := func() {
		if native != nil && native.close() != nil {
			err = workRefused("reviewed workspace native handle close")
			result = WorkResult{}
		}
	}
	if candidates != nil {
		if !validChangeCandidates(files, candidates) {
			return result, workRefused("reviewed workspace candidates")
		}
		native, e = prepareNativeChanges(ctx, client)
		if e != nil {
			return result, e
		}
		defer closeNative()
		defer func() {
			if err != nil {
				result = WorkResult{}
			}
		}()
	}
	if client.validate(ctx, id, "") != nil {
		return result, workRefused("workspace image policy")
	}
	token := make([]byte, 16)
	if _, e = rand.Read(token); e != nil {
		return result, Err
	}
	transaction := hex.EncodeToString(token)
	name := "anv-" + transaction
	volume := "anv-work-" + transaction
	var cid string
	var journal *workJournal
	if online != nil {
		defer func() {
			online.beginCleanup(err)
			if online.finish() != nil {
				online.noteFailure("cleanup")
				err = workRefused("online workspace exact network cleanup; state retained")
			}
			if err != nil {
				result = WorkResult{}
			}
		}()
		if pty != online.interactive || native == nil || stateDir == "" || online.begin(ctx, client, native, stateDir, transaction, id) != nil {
			return result, workRefused("online workspace policy setup; state retained")
		}
		online.phase = "container-capture"
	}
	if stateDir != "" && online == nil {
		journal, e = newWorkJournal(ctx, stateDir, client, id, transaction)
		if e != nil {
			return result, workRefused("private runtime journal")
		}
		// Registered before resource cleanup so the OS lease stays held until
		// the container and volume have both been reconciled.
		defer func() {
			defer journal.close()
			if err == nil {
				cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if !journalAbsent(cleanup, client, journal) || journal.done() != nil {
					err = workRefused("runtime journal completion")
				}
			}
		}()
		if _, e := fmt.Fprintf(stderr, "runtime transaction: %s\n", transaction); e != nil {
			return result, workRefused("runtime transaction status")
		}
	}
	// This is a newly-created, bounded memory volume, never a host source bind.
	// Cleanup runs after container cleanup, and only for our exact labelled volume.
	defer func() {
		if online != nil {
			online.beginCleanup(err)
		}
		closeNative()
		if online != nil && online.unresolvedAllocation() {
			online.noteFailure(online.phase)
			err = workRefused("online allocation unresolved; state retained")
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, e := client.volume(cleanup, volume, transaction); e != nil {
			if err == nil {
				err = workRefused("workspace memory cleanup state")
			}
			return
		}
		if client.command(cleanup, "volume", "rm", volume).Run() != nil && err == nil {
			err = workRefused("workspace memory cleanup")
		}
	}()
	if online != nil {
		online.volumeAttempted = true
	}
	if client.command(ctx, "volume", "create", "--driver=local", "--label=org.anv.run="+transaction, "--opt=type=tmpfs", "--opt=device=tmpfs", "--opt=o="+workTmpfs, volume).Run() != nil {
		return result, workRefused("private memory workspace unavailable")
	}
	mountpoint, e := client.volume(ctx, volume, transaction)
	if e != nil {
		return result, workRefused("workspace memory policy")
	}
	if journal != nil && journal.volume(mountpoint) != nil {
		return result, workRefused("workspace memory identity durability")
	}
	if online != nil && online.recordVolume(mountpoint) != nil {
		return result, workRefused("online workspace volume identity durability")
	}
	args, e := client.workArgs(id, volume)
	if e != nil {
		return result, e
	}
	if online != nil {
		args, e = online.arguments(args)
		if e != nil {
			return result, e
		}
	}
	index := len(args) - 2
	args = append(append(append([]string(nil), args[:index]...), "--name="+name, "--label=org.anv.run="+transaction), args[index:]...)
	defer func() {
		if online != nil {
			online.beginCleanup(err)
		}
		if online != nil && online.quarantine() != nil {
			online.noteFailure("cleanup")
			err = workRefused("online workspace egress revocation; state retained")
		}
		closeNative()
		if online != nil && online.unresolvedAllocation() {
			err = workRefused("online allocation unresolved; state retained")
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ownedID, e := ownedContainer(cleanup, client, name, transaction, cid)
		if e != nil {
			if err == nil {
				err = workRefused("workspace cleanup")
			}
			return
		}
		state, stateErr := client.command(cleanup, "inspect", "--format={{.State.Paused}}", ownedID).Output()
		if stateErr != nil {
			if err == nil {
				err = workRefused("workspace cleanup state")
			}
			return
		}
		if strings.TrimSpace(string(state)) == "true" && client.command(cleanup, "unpause", ownedID).Run() != nil {
			if err == nil {
				err = workRefused("workspace cleanup")
			}
		}
		if client.command(cleanup, "rm", "--force", ownedID).Run() != nil {
			if err == nil {
				err = workRefused("workspace cleanup")
			}
		}
	}()
	if online != nil {
		online.containerAttempted = true
	}
	b, e := client.command(ctx, args...).Output()
	if e != nil {
		return result, workRefused("workspace create")
	}
	createdID := strings.TrimSpace(string(b))
	if !regexpContainerID(createdID) {
		return result, workRefused("workspace create identity")
	}
	cid = createdID
	if online != nil && online.recordContainer(cid) != nil {
		return result, workRefused("online workspace container identity durability")
	}
	if journal != nil && journal.container(cid) != nil {
		return result, workRefused("workspace identity durability")
	}
	if online == nil && client.inspect(ctx, cid, nil, volume, mountpoint) != nil || online != nil && online.inspect(ctx, cid, volume, mountpoint) != nil {
		return result, workRefused("workspace runtime policy")
	}
	if client.command(ctx, "start", cid).Run() != nil {
		return result, workRefused("workspace start")
	}
	// Require an effective freezer before accepting source or invoking the tool.
	if client.command(ctx, "pause", cid).Run() != nil {
		return result, workRefused("workspace requires container freeze support")
	}
	if native != nil {
		if e := native.capture(ctx, cid, volume, mountpoint, transaction, id); e != nil {
			return WorkResult{}, e
		}
	}
	if online != nil && online.install(ctx, cid) != nil {
		return result, workRefused("online workspace namespace policy; state retained")
	}
	if online != nil {
		online.phase = "auth-intake"
	}
	if client.command(ctx, "unpause", cid).Run() != nil {
		return result, workRefused("workspace unfreeze")
	}
	if online != nil && online.deliverAuth(ctx, cid) != nil {
		return result, workRefused("online workspace limited authentication; state retained")
	}
	// A non-root archive receiver writes only private container tmpfs. Direct
	// daemon archive writes are refused by read-only root policies; never relax
	// that policy or replace it with a host source mount.
	copyIn := client.command(ctx, "exec", "--interactive", "--user=65534:65534", "--", cid, "/bin/tar", "-x", "-f", "-", "-C", "/work")
	copyIn.Stdin = bytes.NewReader(payload)
	if copyIn.Run() != nil {
		return result, workRefused("workspace input copy")
	}
	if native != nil {
		if e := native.current(ctx, false); e != nil {
			return WorkResult{}, fmt.Errorf("%w: reviewed workspace running custody", e)
		}
	}
	if online != nil && online.fence(ctx, false) != nil {
		return result, workRefused("online workspace current policy; state retained")
	}
	if online != nil {
		online.phase = "agent-exec"
	}
	execArgs := []string{"exec", "--interactive", "--user=65534:65534", "--workdir=/work"}
	if pty {
		execArgs = append(execArgs, "--tty", "--detach-keys=ctrl-p,ctrl-q")
	}
	execArgs = append(execArgs, "--", cid)
	c := client.command(ctx, append(execArgs, argv...)...)
	c.Stdin = in
	c.Stdout = out
	c.Stderr = stderr
	if terminal != nil {
		c.Stdin, c.Stdout = terminal.input, terminal.output
	}
	if terminal == nil {
		e = c.Run()
	} else {
		e = func() error {
			if e := c.Start(); e != nil {
				return e
			}
			stop := terminal.refreshResize(c.Process)
			defer stop()
			return c.Wait()
		}()
	}
	if terminal != nil && terminal.finish() != nil {
		return WorkResult{}, workRefused("owner terminal restoration")
	}
	if ctx.Err() != nil {
		return result, Err
	}
	if pty && e != nil {
		return WorkResult{}, workRefused("PTY client session failed")
	}
	if e != nil {
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() < 1 || exit.ExitCode() >= 125 {
			return result, Err
		}
		result.ExitCode = exit.ExitCode()
	}
	// Freeze all processes (including detached children) before reading edits.
	// Unsupported freezing fails closed; no live filesystem race fallback.
	if online != nil {
		online.phase = "container-capture"
	}
	if client.command(ctx, "pause", cid).Run() != nil {
		return result, workRefused("workspace freeze")
	}
	state, e := client.command(ctx, "inspect", "--format={{.State.Paused}}", cid).Output()
	if e != nil || strings.TrimSpace(string(state)) != "true" {
		return result, workRefused("workspace freeze verification")
	}
	if native != nil {
		if online != nil && online.fence(ctx, true) != nil {
			return WorkResult{}, workRefused("online workspace frozen policy; state retained")
		}
		result.Files, e = native.collect(ctx, candidates)
		if e != nil {
			return WorkResult{}, e
		}
		closeNative()
		return result, err
	}
	result.Files = make(map[string][]byte, len(files))
	names := make([]string, 0, len(files))
	for p := range files {
		names = append(names, p)
	}
	sort.Strings(names)
	exported := 0
	for _, p := range names {
		child, cancel := context.WithCancel(ctx)
		cap := &boundedBuffer{limit: workFileLimit + 65536, cancel: cancel}
		copyOut := client.command(child, "cp", cid+":/work/"+p, "-")
		copyOut.Stdout = cap
		e = copyOut.Run()
		cancel()
		if e != nil || cap.exceeded {
			return WorkResult{}, workRefused("workspace output copy")
		}
		content, e := workFile(cap.Bytes(), path.Base(p))
		if e != nil {
			return WorkResult{}, workRefused("workspace output validation")
		}
		exported += len(content)
		if exported > 16*workFileLimit {
			return WorkResult{}, Err
		}
		result.Files[p] = content
	}
	return result, nil
}
func regexpContainerID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type boundedBuffer struct {
	buffer   bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	exceeded bool
}

func (b *boundedBuffer) Bytes() []byte { return b.buffer.Bytes() }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buffer.Len() {
		b.exceeded = true
		b.cancel()
		return 0, Err
	}
	return b.buffer.Write(p)
}

func workArchive(files map[string][]byte) ([]byte, error) {
	// The stage package validates names/content before this call. Validate path
	// containment here as well so this internal transport has no unsafe API path.
	names := make([]string, 0, len(files))
	total := 0
	for p, b := range files {
		if !workPath(p) || len(b) > workFileLimit {
			return nil, Err
		}
		names = append(names, p)
		total += len(b)
	}
	if total > 16*workFileLimit {
		return nil, Err
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	dirs := map[string]bool{".anv-home": true, ".anv-tmp": true}
	for _, p := range names {
		for parent := path.Dir(p); parent != "."; parent = path.Dir(parent) {
			dirs[parent] = true
		}
	}
	sorted := make([]string, 0, len(dirs))
	for d := range dirs {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	for _, d := range sorted {
		if tw.WriteHeader(&tar.Header{Name: d + "/", Typeflag: tar.TypeDir, Mode: 0700, Uid: 65534, Gid: 65534}) != nil {
			return nil, Err
		}
	}
	for _, p := range names {
		b := files[p]
		if tw.WriteHeader(&tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0600, Uid: 65534, Gid: 65534, Size: int64(len(b))}) != nil {
			return nil, Err
		}
		if _, e := tw.Write(b); e != nil {
			return nil, Err
		}
	}
	if tw.Close() != nil {
		return nil, Err
	}
	return buf.Bytes(), nil
}
func workPath(p string) bool {
	if p == ".anv" {
		return true
	}
	if p == "" || path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		for i, r := range c {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || (i > 0 && (r == '.' || r == '-')) {
				continue
			}
			return false
		}
	}
	return true
}
func workFile(archive []byte, expected string) ([]byte, error) {
	physicalSize, framingErr := workTarFraming(archive, expected)
	if framingErr != nil {
		return nil, Err
	}
	raw := bytes.NewReader(archive)
	tr := tar.NewReader(raw)
	h, e := tr.Next()
	if e != nil || h.Name != expected || h.Typeflag != tar.TypeReg || h.Linkname != "" || h.Size < 0 || h.Size != physicalSize {
		return nil, Err
	}
	if h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX || len(h.Xattrs) != 0 {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(tr, workFileLimit+1))
	if e != nil || int64(len(b)) != h.Size {
		return nil, Err
	}
	if _, e = tr.Next(); e != io.EOF {
		return nil, Err
	}
	return b, nil
}

// Validate actual daemon configuration; a disk-backed or foreign volume is not
// an acceptable substitute for the requested private memory filesystem.
func dockerWorkVolume(ctx context.Context, client runtimeClient, name, transaction string) (string, error) {
	b, e := dockerOutput(ctx, client, "volume", "inspect", name)
	if e != nil {
		return "", Err
	}
	var v []struct {
		Name       string
		Driver     string
		Mountpoint string
		Labels     map[string]string
		Options    map[string]string
	}
	if json.Unmarshal(b, &v) != nil || len(v) != 1 {
		return "", Err
	}
	m := v[0]
	if m.Name != name || m.Driver != "local" || m.Mountpoint == "" || m.Labels["org.anv.run"] != transaction || len(m.Options) != 3 || m.Options["type"] != "tmpfs" || m.Options["device"] != "tmpfs" || m.Options["o"] != workTmpfs {
		return "", Err
	}
	return m.Mountpoint, nil
}

func validWorkVolumeName(name string) bool {
	const prefix = "anv-work-"
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+32 {
		return false
	}
	for _, c := range strings.TrimPrefix(name, prefix) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
