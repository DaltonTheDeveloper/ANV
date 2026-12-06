//go:build linux

package guard

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

func serviceLeaseActive(p *podmanServiceRoot) bool {
	f, e := securefs.OpenRootFile(p.root, "service.lease", os.O_RDONLY, 0)
	if e != nil {
		return false
	}
	defer f.Close()
	id, e := securefs.Identity(f)
	if e != nil || id != p.profile.Lease || !securefs.Private(f, false) {
		return false
	}
	// Only an actual conflicting exclusive lease proves supervision. A
	// temporarily acquired shared lease is released on Close and means refusal.
	e = unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	return e == unix.EWOULDBLOCK || e == unix.EAGAIN
}
func readKernel(name string, limit int64) ([]byte, error) {
	f, e := os.Open(name)
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, Err
	}
	return b, nil
}
func processBirth(pid int) (string, error) {
	if pid < 1 {
		return "", Err
	}
	b, e := readKernel(fmt.Sprintf("/proc/%d/stat", pid), 16384)
	end := bytes.LastIndexByte(b, ')')
	if e != nil || end < 0 {
		return "", Err
	}
	fields := strings.Fields(string(b[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" {
		return "", Err
	}
	if _, e := strconv.ParseUint(fields[19], 10, 64); e != nil {
		return "", Err
	}
	return fields[19], nil
}
func serviceSocketIdentity(name string) (string, error) {
	var st unix.Stat_t
	if unix.Lstat(name, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Mode&0777 != 0600 {
		return "", Err
	}
	return fmt.Sprintf("unix:%d:%d", st.Dev, st.Ino), nil
}
func unixPeerCredentials(conn net.Conn) (*unix.Ucred, error) {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, Err
	}
	raw, e := u.SyscallConn()
	if e != nil {
		return nil, Err
	}
	var cred *unix.Ucred
	var peerErr error
	if raw.Control(func(fd uintptr) { cred, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || peerErr != nil || cred == nil || cred.Pid < 1 {
		return nil, Err
	}
	return cred, nil
}
func validatePodmanPeer(p *podmanServiceRoot, peer podmanPeer) error {
	id, e := serviceSocketIdentity(filepath.Join(p.path, "service.sock"))
	if e != nil || id != peer.Socket {
		return Err
	}
	birth, e := processBirth(peer.PID)
	if e != nil || birth != peer.Birth {
		return Err
	}
	f, e := os.Open(fmt.Sprintf("/proc/%d/exe", peer.PID))
	if e != nil {
		return Err
	}
	exeID, e := securefs.Identity(f)
	f.Close()
	if e != nil || exeID != p.profile.Tools["podman"].Identity {
		return Err
	}
	argv, e := readKernel(fmt.Sprintf("/proc/%d/cmdline", peer.PID), 32768)
	want := append([]string{p.profile.Tools["podman"].Path}, p.serverArgs()...)
	if e != nil || !bytes.Equal(argv, []byte(strings.Join(want, "\x00")+"\x00")) {
		return Err
	}
	endBirth, e := processBirth(peer.PID)
	endID, se := serviceSocketIdentity(filepath.Join(p.path, "service.sock"))
	if e != nil || se != nil || endBirth != peer.Birth || endID != peer.Socket || !p.current() {
		return Err
	}
	return nil
}
func dialPodmanPeer(ctx context.Context, p *podmanServiceRoot) (net.Conn, podmanPeer, error) {
	name := filepath.Join(p.path, "service.sock")
	id, e := serviceSocketIdentity(name)
	if e != nil {
		return nil, podmanPeer{}, Err
	}
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, e := (&net.Dialer{}).DialContext(child, "unix", name)
	if e != nil {
		return nil, podmanPeer{}, Err
	}
	cred, e := unixPeerCredentials(conn)
	if e != nil || cred.Uid != 0 {
		conn.Close()
		return nil, podmanPeer{}, Err
	}
	birth, e := processBirth(int(cred.Pid))
	peer := podmanPeer{Socket: id, PID: int(cred.Pid), Birth: birth}
	if e != nil || validatePodmanPeer(p, peer) != nil {
		conn.Close()
		return nil, podmanPeer{}, Err
	}
	return conn, peer, nil
}
