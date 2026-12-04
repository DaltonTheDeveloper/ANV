//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

func CheckOnlineOwnerPlatform() error {
	var u unix.Utsname
	if !nativeChangesSupported() || unix.Uname(&u) != nil || !workPTYKernelSupported(unix.ByteSliceToString(u.Release[:])) {
		return errOnlinePolicy
	}
	for fd := 0; fd < 3; fd++ {
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); e != nil {
			return errOnlinePolicy
		}
	}
	return nil
}

func openOnlineTool(names ...string) (*onlineTool, error) {
	for _, name := range names {
		parent, e := os.Stat(filepath.Dir(name))
		if e != nil || !parent.IsDir() {
			continue
		}
		var p unix.Stat_t
		if unix.Stat(filepath.Dir(name), &p) != nil || p.Uid != 0 || p.Mode&0022 != 0 {
			continue
		}
		f, e := os.Open(name)
		if e != nil {
			continue
		}
		info, e := f.Stat()
		if e != nil || !securefs.TrustedExecutable(info) || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || info.Size() <= 0 || info.Size() > 32<<20 {
			f.Close()
			continue
		}
		return &onlineTool{name, f, info}, nil
	}
	return nil, errOnlinePolicy
}

func (t *onlineTool) current() bool {
	if t == nil || t.file == nil {
		return false
	}
	held, e := t.file.Stat()
	named, ne := os.Stat(t.name)
	return e == nil && ne == nil && os.SameFile(t.info, held) && os.SameFile(t.info, named) && held.Mode() == t.info.Mode() && held.Size() == t.info.Size() && held.ModTime().Equal(t.info.ModTime()) && named.Mode() == held.Mode() && named.Size() == held.Size() && named.ModTime().Equal(held.ModTime()) && securefs.TrustedExecutable(held)
}

func (s *onlineSession) nftCommand(ctx context.Context, namespace bool, input []byte, args ...string) (result []byte, err error) {
	defer func() {
		if err != nil {
			if namespace {
				s.refused("guest-firewall-command")
			} else {
				s.refused("host-firewall-command")
			}
			if s.phase == "cleanup" {
				s.noteFailure("cleanup")
			} else if namespace {
				s.noteFailure("netns-firewall")
			} else {
				s.noteFailure("host-firewall")
			}
		}
	}()
	if ctx.Err() != nil || !s.nft.current() || !s.nsenter.current() || s.hostNamespaceCurrent() != nil || namespace && s.namespaceCurrent() != nil {
		return nil, errOnlinePolicy
	}
	child, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	selected := s.hostNetns
	if namespace {
		selected = s.netns
	}
	a := append([]string{"--net=/proc/self/fd/3", "--", s.nft.name}, args...)
	command := exec.CommandContext(child, s.nsenter.name, a...)
	command.ExtraFiles = []*os.File{selected}
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.Stdin = bytes.NewReader(input)
	output := &boundedBuffer{limit: 131072, cancel: cancel}
	command.Stdout = output
	if command.Run() != nil || output.exceeded || child.Err() != nil || !s.nft.current() || !s.nsenter.current() || s.hostNamespaceCurrent() != nil || namespace && s.namespaceCurrent() != nil {
		return nil, errOnlinePolicy
	}
	return output.Bytes(), nil
}

func (s *onlineSession) firewallCurrent(ctx context.Context, host, active bool) error {
	raw, e := s.nftCommand(ctx, !host, nil, "-j", "list", "table", "inet", s.table)
	if e != nil {
		return errOnlinePolicy
	}
	if validateOnlineNft(raw, s.table, s.bridge, s.policy, host, active) != nil {
		detail := "guest-firewall-schema"
		if host {
			detail = "host-firewall-schema"
		}
		s.noteFirewallFailure(detail, raw, host, active)
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) networkCurrent(ctx context.Context, expectedCID string) error {
	if s.bridgeFile != nil && s.bridgeCurrent() != nil {
		return errOnlinePolicy
	}
	raw, e := dockerOutput(ctx, s.client, "network", "inspect", s.networkID)
	if e != nil || len(raw) > 65536 {
		return errOnlinePolicy
	}
	if _, e := podmanJSON(raw); e != nil {
		return errOnlinePolicy
	}
	var rows []struct {
		ID, Name, Driver, Scope                   string
		Internal, EnableIPv6, Attachable, Ingress *bool
		Labels, Options                           map[string]string
		Containers                                map[string]json.RawMessage
		IPAM                                      struct {
			Driver  string
			Options map[string]string
			Config  []struct{ Subnet, Gateway string }
		}
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
		return errOnlinePolicy
	}
	r := rows[0]
	if r.ID != s.networkID || r.Name != s.network || r.Driver != "bridge" || r.Scope != "local" || r.Internal == nil || *r.Internal || r.EnableIPv6 == nil || *r.EnableIPv6 || r.Attachable == nil || *r.Attachable || r.Ingress == nil || *r.Ingress || len(r.Labels) != 1 || r.Labels["org.anv.online"] != s.transaction || len(r.Options) != 2 || r.Options["com.docker.network.bridge.name"] != s.bridge || r.Options["com.docker.network.bridge.enable_icc"] != "false" || r.IPAM.Driver != "default" || len(r.IPAM.Options) != 0 || len(r.IPAM.Config) != 1 || !onlinePrivateSubnet(r.IPAM.Config[0].Subnet, r.IPAM.Config[0].Gateway) {
		return errOnlinePolicy
	}
	if expectedCID == "" {
		if len(r.Containers) != 0 {
			return errOnlinePolicy
		}
	} else if len(r.Containers) != 1 || r.Containers[expectedCID] == nil {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) begin(ctx context.Context, client runtimeClient, native *nativeChangesSession, state, transaction, image string) error {
	s.phase = "preflight"
	if CheckOnlineOwnerPlatform() != nil || native == nil || !podmanTransaction("org.anv.run", transaction) || ValidateOnlinePolicy(s.policy) != nil {
		return errOnlinePolicy
	}
	s.client, s.native, s.transaction, s.image = client, native, transaction, image
	s.network, s.bridge, s.table = "anv-online-"+transaction, "anvo"+transaction[:11], "anv_online_"+transaction
	if _, e := os.Lstat("/sys/class/net/" + s.bridge); !os.IsNotExist(e) {
		return errOnlinePolicy // Never apply host policy to an existing link.
	}
	var e error
	s.nft, e = openOnlineTool("/usr/sbin/nft", "/usr/bin/nft")
	if e != nil {
		return e
	}
	s.nsenter, e = openOnlineTool("/usr/bin/nsenter", "/bin/nsenter")
	if e != nil || native.daemonCurrent(ctx) != nil || s.pinHostNamespace() != nil || s.openJournal(ctx, state) != nil {
		return errOnlinePolicy
	}
	// Exclusive table creation and pre-start bridge drop precede all guest code.
	if _, e = s.nftCommand(ctx, false, onlineNftProgram(s.table, s.bridge, s.policy, true, false, false), "-j", "-f", "-"); e != nil {
		return e
	}
	s.hostAcknowledged = true
	if s.firewallCurrent(ctx, true, false) != nil {
		return errOnlinePolicy
	}
	s.phase = "network-allocation"
	s.networkAttempted = true
	raw, e := dockerOutput(ctx, client, "network", "create", "--driver=bridge", "--label=org.anv.online="+transaction, "--opt=com.docker.network.bridge.name="+s.bridge, "--opt=com.docker.network.bridge.enable_icc=false", s.network)
	if e != nil {
		return errOnlinePolicy
	}
	s.networkID, e = onlineTrimID(raw)
	if e != nil {
		return e
	}
	s.networkAcknowledged = true
	if s.networkCurrent(ctx, "") != nil || s.pinBridge() != nil || s.journal.write(".online.network", []byte(s.networkID)) != nil || s.firewallCurrent(ctx, true, false) != nil {
		return errOnlinePolicy
	}
	s.inspection = &onlineInspectionPolicy{s.network, s.networkID, onlineHosts(s.policy)}
	native.online = s.inspection
	return nil
}

func (s *onlineSession) pinHostNamespace() error {
	var e error
	s.hostNetnsID = s.native.daemonNamespaces["net"]
	s.hostNetns, e = os.Open(fmt.Sprintf("/proc/%d/ns/net", s.native.daemonPID))
	if e != nil {
		return errOnlinePolicy
	}
	fd, e := unix.FcntlInt(s.native.daemonPIDFD.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if e != nil {
		return errOnlinePolicy
	}
	s.hostDaemonPIDFD = os.NewFile(uintptr(fd), "anv-original-online-dockerd-pidfd")
	if s.hostDaemonPIDFD == nil {
		unix.Close(fd)
		return errOnlinePolicy
	}
	return s.hostNamespaceCurrent()
}

func (s *onlineSession) hostNamespaceCurrent() error {
	if s.native == nil || s.hostNetns == nil || !changesPIDLive(s.hostDaemonPIDFD) || s.hostNetnsID == "" {
		return errOnlinePolicy
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(s.hostNetns.Fd()), &st) != nil || unix.Fstatfs(int(s.hostNetns.Fd()), &fs) != nil || fs.Type != unix.NSFS_MAGIC || s.hostNetnsID != fmt.Sprintf("net:[%d]", st.Ino) {
		return errOnlinePolicy
	}
	self, e := os.Readlink("/proc/thread-self/ns/net")
	daemon, de := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", s.native.daemonPID))
	if e != nil || de != nil || self != s.hostNetnsID || daemon != s.hostNetnsID || !changesPIDLive(s.hostDaemonPIDFD) {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) bridgeIndexRead() (int, error) {
	if s.bridgeFile == nil {
		return 0, errOnlinePolicy
	}
	fd, e := unix.Openat(int(s.bridgeFile.Fd()), "ifindex", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return 0, errOnlinePolicy
	}
	f := os.NewFile(uintptr(fd), "anv-original-online-bridge-index")
	if f == nil {
		unix.Close(fd)
		return 0, errOnlinePolicy
	}
	raw, re := io.ReadAll(io.LimitReader(f, 33))
	ce := f.Close()
	index, pe := strconv.Atoi(strings.TrimSuffix(string(raw), "\n"))
	if re != nil || ce != nil || pe != nil || index <= 0 || string(raw) != strconv.Itoa(index)+"\n" {
		return 0, errOnlinePolicy
	}
	return index, nil
}

func (s *onlineSession) pinBridge() error {
	var e error
	s.bridgeFile, e = os.Open("/sys/class/net/" + s.bridge)
	if e != nil {
		return errOnlinePolicy
	}
	s.bridgeInfo, e = s.bridgeFile.Stat()
	var fs unix.Statfs_t
	if e != nil || !s.bridgeInfo.IsDir() || unix.Fstatfs(int(s.bridgeFile.Fd()), &fs) != nil || fs.Type != unix.SYSFS_MAGIC {
		return errOnlinePolicy
	}
	s.bridgeIndex, e = s.bridgeIndexRead()
	if e != nil {
		return e
	}
	return s.bridgeCurrent()
}

func (s *onlineSession) bridgeCurrent() error {
	if s.bridgeFile == nil || s.bridgeInfo == nil {
		return errOnlinePolicy
	}
	held, e := s.bridgeFile.Stat()
	named, ne := os.Stat("/sys/class/net/" + s.bridge)
	index, ie := s.bridgeIndexRead()
	if e != nil || ne != nil || ie != nil || !os.SameFile(s.bridgeInfo, held) || !os.SameFile(s.bridgeInfo, named) || index != s.bridgeIndex {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) namespaceCurrent() error {
	if s.netns == nil || s.native == nil || !changesPIDLive(s.native.initPIDFD) {
		return errOnlinePolicy
	}
	var held, self unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(s.netns.Fd()), &held) != nil || unix.Fstatfs(int(s.netns.Fd()), &fs) != nil || fs.Type != unix.NSFS_MAGIC {
		return errOnlinePolicy
	}
	name, e := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", s.native.initPID))
	if e != nil || name != s.netnsID || name != fmt.Sprintf("net:[%d]", held.Ino) || name != s.native.initNamespaces["net"] {
		return errOnlinePolicy
	}
	fd, e := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if e != nil {
		return errOnlinePolicy
	}
	se := unix.Fstat(fd, &self)
	ce := unix.Close(fd)
	if se != nil || ce != nil || self.Dev == held.Dev && self.Ino == held.Ino {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) install(ctx context.Context, cid string) error {
	s.phase = "netns-firewall"
	if s.active {
		return s.refused("install-already-active")
	}
	if s.native.current(ctx, true) != nil {
		return s.refused("install-native-custody")
	}
	if s.firewallCurrent(ctx, true, false) != nil {
		return errOnlinePolicy
	}
	if s.networkCurrent(ctx, cid) != nil {
		return s.refused("install-network")
	}
	var e error
	s.netns, e = os.Open(fmt.Sprintf("/proc/%d/ns/net", s.native.initPID))
	if e != nil {
		return s.refused("install-netns-open")
	}
	s.netnsID = s.native.initNamespaces["net"]
	if s.namespaceCurrent() != nil {
		return s.refused("install-netns-identity")
	}
	if s.pinAuthDirectory() != nil || s.authDirectoryCurrent() != nil {
		return errOnlinePolicy
	}
	if _, e = s.nftCommand(ctx, true, onlineNftProgram(s.table, s.bridge, s.policy, false, true, false), "-j", "-f", "-"); e != nil || s.firewallCurrent(ctx, false, true) != nil {
		return errOnlinePolicy
	}
	if _, e = s.nftCommand(ctx, false, onlineNftProgram(s.table, s.bridge, s.policy, true, true, true), "-j", "-f", "-"); e != nil || s.firewallCurrent(ctx, true, true) != nil {
		return errOnlinePolicy
	}
	s.active = true
	return s.fence(ctx, true)
}

func (s *onlineSession) fence(ctx context.Context, paused bool) error {
	if !s.active {
		return s.refused("fence-not-active")
	}
	if s.native.current(ctx, paused) != nil {
		return s.refused("fence-native-custody")
	}
	if s.authDirectoryCurrent() != nil {
		return errOnlinePolicy
	}
	if s.networkCurrent(ctx, s.journal.cid) != nil {
		return s.refused("fence-network")
	}
	if s.firewallCurrent(ctx, true, true) != nil || s.firewallCurrent(ctx, false, true) != nil {
		return errOnlinePolicy
	}
	if ctx.Err() != nil {
		return s.refused("fence-context")
	}
	return nil
}

func (s *onlineSession) openAuthDirectory() (*os.File, error) {
	fd, e := unix.Open(fmt.Sprintf("/proc/%d/root", s.native.initPID), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, s.refused("auth-root-open")
	}
	root := os.NewFile(uintptr(fd), "anv-online-init-root")
	if root == nil {
		unix.Close(fd)
		return nil, s.refused("auth-root-open")
	}
	child, e := changeOpen(root, strings.TrimPrefix(onlineAuthMount, "/"), true, false)
	closed := root.Close()
	if e != nil || closed != nil {
		if e == nil {
			unix.Close(child)
		}
		return nil, s.refused("auth-directory-open")
	}
	f := os.NewFile(uintptr(child), "anv-online-private-auth-tmpfs")
	if f == nil {
		unix.Close(child)
		return nil, s.refused("auth-directory-open")
	}
	return f, nil
}

func (s *onlineSession) pinAuthDirectory() error {
	var e error
	s.authDirectory, e = s.openAuthDirectory()
	if e != nil {
		return e
	}
	s.authStamp, e = changesStamp(s.authDirectory)
	if e != nil || s.authStamp.UID != 65534 || s.authStamp.GID != 65534 || s.authStamp.Mode&unix.S_IFMT != unix.S_IFDIR || s.authStamp.Mode&07777 != 0700 {
		return s.refused("auth-directory-stamp")
	}
	s.authMountID, e = retirementFSMount(s.authDirectory, unix.TMPFS_MAGIC)
	if e != nil {
		s.refused("auth-directory-filesystem")
	}
	return e
}

func (s *onlineSession) authDirectoryCurrent() error {
	if s.authDirectory == nil || s.authMountID == 0 {
		return s.refused("auth-current-handle")
	}
	stamp, e := changesStamp(s.authDirectory)
	mount, me := retirementFSMount(s.authDirectory, unix.TMPFS_MAGIC)
	if e != nil || me != nil || stamp != s.authStamp || mount != s.authMountID {
		return s.refused("auth-current-stamp")
	}
	f, e := s.openAuthDirectory()
	if e != nil {
		return e
	}
	current, se := changesStamp(f)
	actual, ae := retirementFSMount(f, unix.TMPFS_MAGIC)
	ce := f.Close()
	if se != nil || ae != nil || ce != nil || current != stamp || actual != mount {
		return s.refused("auth-current-name")
	}
	raw, e := kernelRead(s.native.init, "mountinfo", 1<<20)
	if e != nil {
		return s.refused("auth-mountinfo-read")
	}
	if validateOnlineAuthMount(raw, mount, fmt.Sprintf("%d:%d", unix.Major(s.authStamp.Device), unix.Minor(s.authStamp.Device))) != nil {
		return s.refused("auth-mountinfo-policy")
	}
	return nil
}

func (s *onlineSession) deliverAuth(ctx context.Context, cid string) error {
	if s.fence(ctx, false) != nil || !validLimitedProviderAuth(s.auth) {
		return errOnlinePolicy
	}
	copy := s.client.command(ctx, "exec", "--interactive", "--user=65534:65534", "--", cid, "/usr/bin/tee", "--", onlineAuthMount+"/provider-key")
	copy.Stdin = bytes.NewReader(s.auth.Token)
	// No credential-bearing command line, environment, host file or stdout.
	if copy.Run() != nil || s.client.command(ctx, "exec", "--user=65534:65534", "--", cid, "/bin/chmod", "0600", onlineAuthMount+"/provider-key").Run() != nil || s.fence(ctx, false) != nil {
		return errOnlinePolicy
	}
	return nil
}

func (s *onlineSession) closeLocal() error {
	var result error
	for _, f := range []*os.File{s.netns, s.bridgeFile, s.hostNetns, s.hostDaemonPIDFD, s.authDirectory} {
		if f != nil && f.Close() != nil {
			result = errOnlinePolicy
		}
	}
	s.netns = nil
	s.bridgeFile = nil
	s.hostNetns, s.hostDaemonPIDFD = nil, nil
	s.authDirectory = nil
	for _, t := range []*onlineTool{s.nft, s.nsenter} {
		if t != nil && t.file != nil {
			if t.file.Close() != nil {
				result = errOnlinePolicy
			}
			t.file = nil
		}
	}
	if s.closeJournal() != nil {
		result = errOnlinePolicy
	}
	return result
}

// Stop admitted egress before cleanup may resume a paused guest. This operates
// only on the already acknowledged exact host table, never unknown allocation
// or a different interface. Failure withholds results; known cleanup still runs.
func (s *onlineSession) quarantine() (result error) {
	defer func() {
		if s.authDirectory != nil {
			if s.authDirectory.Close() != nil {
				result = errOnlinePolicy
			}
			s.authDirectory = nil
		}
	}()
	if s.revocationAttempted {
		if s.revoked {
			return nil
		}
		return errOnlinePolicy
	}
	s.revocationAttempted = true
	if !s.hostAcknowledged || !s.active {
		s.revoked = true
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if s.hostNamespaceCurrent() != nil || s.bridgeCurrent() != nil || s.firewallCurrent(ctx, true, true) != nil {
		return errOnlinePolicy
	}
	if _, e := s.nftCommand(ctx, false, onlineNftProgram(s.table, s.bridge, s.policy, true, false, true), "-j", "-f", "-"); e != nil || s.firewallCurrent(ctx, true, false) != nil {
		return errOnlinePolicy
	}
	s.active = false
	s.revoked = true
	return nil
}

func (s *onlineSession) finish() (result error) {
	if s.finished {
		return s.finishErr
	}
	s.finished = true
	defer func() {
		if s.closeLocal() != nil {
			result = errOnlinePolicy
		}
		s.finishErr = result
	}()
	if s.unresolvedAllocation() {
		return errOnlinePolicy // Keep original deny rules/network/evidence.
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if s.networkAcknowledged {
		if s.journal == nil || !recoveryEngine(ctx, s.client, s.journal) {
			return errOnlinePolicy
		}
		if s.containerAcknowledged {
			id, e := listedDockerContainer(ctx, s.client, s.journal)
			if e != nil || id != "" {
				return errOnlinePolicy
			}
		}
		if s.volumeAcknowledged {
			present, e := listedDockerVolume(ctx, s.client, s.transaction)
			if e != nil || present {
				return errOnlinePolicy
			}
		}
		if s.networkCurrent(ctx, "") != nil || s.client.command(ctx, "network", "rm", s.networkID).Run() != nil {
			return errOnlinePolicy
		}
		for _, filter := range []string{"id=" + s.networkID, "name=^" + s.network + "$"} {
			raw, e := dockerOutput(ctx, s.client, "network", "ls", "--no-trunc", "--filter="+filter, "--format={{.ID}}")
			if e != nil || strings.TrimSpace(string(raw)) != "" {
				return errOnlinePolicy
			}
		}
		if _, e := os.Lstat("/sys/class/net/" + s.bridge); !errors.Is(e, unix.ENOENT) {
			return errOnlinePolicy // Leftover or reused link is never removed/adopted.
		}
	}
	if s.hostAcknowledged {
		// An errored atomic policy replacement may leave either acknowledged
		// closed policy. Both belong to this original exclusive table.
		if s.firewallCurrent(ctx, true, s.active) != nil {
			if s.firewallCurrent(ctx, true, !s.active) != nil {
				return errOnlinePolicy
			}
		}
		raw, _ := json.Marshal(nftObject{"nftables": []any{nftObject{"delete": nftObject{"table": nftObject{"family": "inet", "name": s.table}}}}})
		if _, e := s.nftCommand(ctx, false, raw, "-j", "-f", "-"); e != nil {
			return errOnlinePolicy
		}
		remaining, e := s.nftCommand(ctx, false, nil, "-j", "list", "tables")
		if e != nil || !onlineTableAbsent(remaining, s.table) {
			return errOnlinePolicy
		}
	}
	if s.containerAcknowledged && s.volumeAcknowledged && s.journal != nil {
		if s.journal.write(".online.done", []byte("checked-online-container-volume-network-firewall-absent-1")) != nil {
			return errOnlinePolicy
		}
	}
	return nil
}
