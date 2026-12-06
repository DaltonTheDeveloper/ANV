//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/unix"
)

// These are test-owned copies of the ORIGINAL application's native init/domain
// handles, obtained before selected-value delivery. No PID is imported from JSON.
type applicationWitness struct {
	init          *os.Root
	initFD, group *os.File
	initPID       int
	birth, cgroup string
	stamp         nativeDirIdentity
	argv          []string
	child         *os.Root
	childFD       *os.File
	childPID      int
	childBirth    string
	namespaces    map[string]string
}

func newApplicationWitness(s *applicationSession) (*applicationWitness, error) {
	n := s.native
	w := &applicationWitness{initPID: n.initPID, birth: n.initBirth, cgroup: n.cgroup, stamp: n.groupStamp, argv: append([]string(nil), s.request.Argv...), namespaces: map[string]string{}}
	good := false
	defer func() {
		if !good {
			w.close()
		}
	}()
	var e error
	w.init, e = kernelRoot(fmt.Sprintf("/proc/%d", w.initPID), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return nil, Err
	}
	fd, e := unix.FcntlInt(n.initPIDFD.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if e != nil {
		return nil, Err
	}
	w.initFD = os.NewFile(uintptr(fd), "anv-test-application-init")
	fd, e = unix.FcntlInt(n.groupFile.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if e != nil {
		return nil, Err
	}
	w.group = os.NewFile(uintptr(fd), "anv-test-application-domain")
	for k, v := range n.initNamespaces {
		w.namespaces[k] = v
	}
	birth, e := kernelBirth(w.init, w.initPID)
	stamp, se := changesStamp(w.group)
	if e != nil || se != nil || birth != w.birth || stamp != w.stamp || !changesPIDLive(w.initFD) {
		return nil, Err
	}
	good = true
	return w, nil
}
func (w *applicationWitness) close() error {
	bad := false
	for _, f := range []*os.File{w.childFD, w.initFD, w.group} {
		if f != nil && f.Close() != nil {
			bad = true
		}
	}
	for _, r := range []*os.Root{w.child, w.init} {
		if r != nil && r.Close() != nil {
			bad = true
		}
	}
	if bad {
		return Err
	}
	return nil
}
func (w *applicationWitness) find() error {
	if !changesPIDLive(w.initFD) {
		return Err
	}
	members, e := retirementRead(w.group, "cgroup.procs", unix.CGROUP2_SUPER_MAGIC, 4096)
	if e != nil {
		return Err
	}
	fields := strings.Fields(string(members))
	if len(fields) != 2 {
		return Err
	}
	child := 0
	foundInit := false
	for _, f := range fields {
		pid, e := strconv.Atoi(f)
		if e != nil || pid < 2 || strconv.Itoa(pid) != f {
			return Err
		}
		if pid == w.initPID {
			foundInit = true
		} else {
			child = pid
		}
	}
	if !foundInit || child < 2 {
		return Err
	}
	root, e := kernelRoot(fmt.Sprintf("/proc/%d", child), unix.PROC_SUPER_MAGIC)
	if e != nil {
		return Err
	}
	birth, e := kernelBirth(root, child)
	if e != nil {
		root.Close()
		return Err
	}
	fd, e := unix.PidfdOpen(child, 0)
	if e != nil {
		root.Close()
		return Err
	}
	w.child, w.childFD, w.childPID, w.childBirth = root, os.NewFile(uintptr(fd), "anv-test-application-child"), child, birth
	if !w.live() {
		w.childFD.Close()
		w.child.Close()
		w.childFD, w.child = nil, nil
		return Err
	}
	return nil
}
func (w *applicationWitness) live() bool {
	if w.child == nil || !changesPIDLive(w.initFD) || !changesPIDLive(w.childFD) {
		return false
	}
	ib, ie := kernelBirth(w.init, w.initPID)
	cb, ce := kernelBirth(w.child, w.childPID)
	cg, ge := kernelRead(w.child, "cgroup", 4096)
	status, se := kernelRead(w.child, "status", 32768)
	cmd, ae := kernelRead(w.child, "cmdline", 16385)
	exe, xe := w.child.Readlink("exe")
	stamp, ste := changesStamp(w.group)
	if ie != nil || ce != nil || ge != nil || se != nil || ae != nil || xe != nil || ste != nil || ib != w.birth || cb != w.childBirth || string(cg) != "0::"+w.cgroup+"\n" || !bytes.Equal(cmd, []byte(strings.Join(w.argv, "\x00")+"\x00")) || exe != aa.ApplicationPath || stamp != w.stamp {
		return false
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			if _, duplicate := values[k]; duplicate {
				return false
			}
			values[k] = strings.TrimSpace(v)
		}
	}
	if values["PPid"] != strconv.Itoa(w.initPID) || values["Uid"] != "65534\t65534\t65534\t65534" || values["Gid"] != "65534\t65534\t65534\t65534" || values["NoNewPrivs"] != "1" || values["Seccomp"] != "2" {
		return false
	}
	for _, key := range []string{"CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"} {
		if values[key] != "0000000000000000" {
			return false
		}
	}
	for ns, expected := range w.namespaces {
		value, e := w.child.Readlink("ns/" + ns)
		if e != nil || value != expected {
			return false
		}
	}
	return changesPIDLive(w.initFD) && changesPIDLive(w.childFD)
}

func TestTrustedApplicationNativeOverlap(t *testing.T) {
	if os.Getenv("ANV_REQUIRE_APPLICATION_NATIVE") != "1" {
		t.Skip("explicit trusted application native control required")
	}
	if CheckOnlineOwnerPlatform() != nil {
		t.Fatal("trusted application control requires native Linux root")
	}
	image, agentImage, manifest := os.Getenv("ANV_TEST_APPLICATION_IMAGE"), os.Getenv("ANV_TEST_APPLICATION_AGENT_IMAGE"), os.Getenv("ANV_TEST_APPLICATION_MANIFEST_SHA")
	if !imageID.MatchString(image) || !imageID.MatchString(agentImage) || !aa.Digest(manifest) {
		t.Fatal("immutable reviewed images and manifest required")
	}
	public := os.Getenv("ANV_TEST_APPLICATION_EVIDENCE")
	r, e := os.OpenRoot(public)
	if e != nil {
		t.Fatal("existing public evidence directory required")
	}
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	state, e := os.MkdirTemp("", "anv-application-native-")
	if e != nil {
		t.Fatal("private state")
	}
	if os.Chmod(state, 0700) != nil {
		t.Fatal("private mode")
	}
	var entropy [16]byte
	rand.Read(entropy[:])
	challenge := hex.EncodeToString(entropy[:])
	rand.Read(entropy[:])
	nonce := hex.EncodeToString(entropy[:])
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("synthetic authority")
	}
	defer clear(key)
	plan := aa.Plan{Kind: aa.PlanKind, Version: 1, Root: aa.RootBinding{OS: "linux", Architecture: runtime.GOARCH, Identity: "synthetic-native-root", AuthoritySHA256: aa.Hash(pub), VaultSHA256: strings.Repeat("a", 64)}, WorkerProfileSHA256: strings.Repeat("b", 64), Worker: aa.WorkerBinding{Machine: strings.Repeat("1", 32), Boot: "12345678-1234-1234-1234-123456789abc", Architecture: runtime.GOARCH, WorkerSHA256: strings.Repeat("c", 64), ConfigSHA256: strings.Repeat("d", 64)}, Backend: "docker", Image: image, ManifestSHA256: manifest, Profile: aa.Profile, Argv: []string{aa.ApplicationPath, "--case", "A", "--challenge", challenge, "--hold-ms", "60000"}, Keys: []string{"APP_A"}, Network: "none", Input: "none", Output: "discard", Artifacts: "none", ExpiresUnix: time.Now().Add(3 * time.Minute).Unix(), Nonce: strings.Repeat("2", 64)}
	raw, _ := json.Marshal(plan)
	signature, e := aa.Sign(raw, key, time.Now())
	if e != nil {
		t.Fatal("public plan")
	}
	v, e := aa.Verify(aa.Proof{Plan: raw, Signature: signature, Authority: pub}, time.Now())
	if e != nil {
		t.Fatal("approval")
	}
	prepared, e := PrepareApplication(ctx, state, v, nonce)
	if e != nil {
		t.Fatal("source-free application admission refused")
	}
	session := prepared.(*applicationSession)
	defer session.Close()
	witness, e := newApplicationWitness(session)
	if e != nil {
		t.Fatal("original native witness")
	}
	defer func() {
		if witness.close() != nil {
			t.Error("witness close")
		}
	}()
	selectedA := "ANV synthetic A\nchallenge=" + challenge + "\r\nmultiline=α雪🙂\n"
	selectedB := "ANV synthetic B\r\nchallenge=" + challenge + "\nmultiline=β水🚀\r\n"
	values, e := aa.Select(session.Bootstrap(), map[string]string{"APP_A": selectedA})
	if e != nil {
		t.Fatal("synthetic selected frame")
	}
	type result struct {
		ok  bool
		err error
	}
	done := make(chan result, 1)
	go func() { ok, e := session.Run(ctx, values); done <- result{ok, e} }()
	joined := false
	defer func() {
		cancel()
		session.Close()
		if !joined {
			<-done
		}
		values.Clear()
	}()
	found := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if witness.find() == nil {
			found = true
			break
		}
		select {
		case result := <-done:
			joined = true
			t.Fatalf("application ended before live control (known=%v)", result.err == nil)
		case <-ctx.Done():
			t.Fatal("native control canceled")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !found || !witness.live() {
		t.Fatal("actual application child not live")
	}
	// Only public hashes/paths enter the untrusted agent. No selected value,
	// vault, authority, socket or application mount is given to this container.
	script := `import os,hashlib,json,socket
assert os.path.isfile('/proc/self/status')
self_status=open('/proc/self/status','rb').read(32769)
assert 0<len(self_status)<=32768 and b'Name:' in self_status and b'Pid:' in self_status
self_env=open('/proc/self/environ','rb').read(1048577)
assert 0<len(self_env)<=1048576 and self_env.endswith(b'\0')
self_entries=self_env[:-1].split(b'\0')
assert self_entries.count(b'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')==1
assert all(entry.partition(b'=')[0] not in (b'APP_A',b'APP_B') for entry in self_entries)
for name in ('APP_A','APP_B'):
 assert name not in os.environ
for path in (` + strconv.Quote(state) + `, '/etc/anv-application/worker.json','/application','/run/docker.sock','/var/run/docker.sock'):
 assert not os.path.exists(path)
for pid in (` + strconv.Itoa(witness.initPID) + `,` + strconv.Itoa(witness.childPID) + `):
 try:
  open('/proc/%d/environ'%pid,'rb').read(1048577)
 except (FileNotFoundError,PermissionError): pass
 else: raise AssertionError('foreign host process visible')
readable_processes=0
for pid in os.listdir('/proc'):
 if not pid.isdigit(): continue
 try: data=open('/proc/'+pid+'/environ','rb').read(1048577)
 except (FileNotFoundError,PermissionError,ProcessLookupError): continue
 assert len(data)<=1048576
 readable_processes+=1
 for entry in data.split(b'\0'):
  value=entry.partition(b'=')[2]
  assert hashlib.sha256(value).hexdigest() not in (` + strconv.Quote(aa.Hash([]byte(selectedA))) + `,` + strconv.Quote(aa.Hash([]byte(selectedB))) + `)
assert readable_processes>0
print('ANV_TRUSTED_APPLICATION_AGENT_DENIALS_PASS')
`
	out := boundedBuffer{limit: 1 << 20, cancel: cancel}
	stderr := boundedBuffer{limit: 1 << 20, cancel: cancel}
	if Run(ctx, agentImage, []string{"/usr/local/bin/python3", "-I", "-c", script}, &out, &stderr) != nil || string(out.Bytes()) != "ANV_TRUSTED_APPLICATION_AGENT_DENIALS_PASS\n" || len(stderr.Bytes()) != 0 {
		t.Fatal("guarded untrusted agent negative controls")
	}
	if !witness.live() {
		t.Fatal("original application child not live after agent controls")
	}
	completed := <-done
	joined = true
	values.Clear()
	if completed.err != nil || !completed.ok {
		t.Fatal("application terminal cleanup refused")
	}
	receipt := struct {
		Kind              string `json:"kind"`
		Image             string `json:"image"`
		AgentImage        string `json:"agent_image"`
		ManifestSHA256    string `json:"manifest_sha256"`
		LiveBefore        bool   `json:"application_child_live_before"`
		LiveAfter         bool   `json:"application_child_live_after"`
		AgentDenied       bool   `json:"agent_controls_passed"`
		NormalCleanup     bool   `json:"normal_cleanup_checked"`
		ValuesSentToAgent bool   `json:"values_sent_to_agent"`
		ResultAuthority   bool   `json:"result_authority"`
		NativeHost        bool   `json:"native_host_launch"`
	}{"anv-guarded-application-native-overlap-1", image, agentImage, manifest, true, true, true, true, false, false, false}
	data, _ := json.Marshal(receipt)
	f, e := securefs.OpenRootFile(r, "public-trusted-application-native.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if e != nil {
		t.Fatal("exclusive native receipt")
	}
	n, we := f.Write(data)
	modeErr := f.Chmod(0644)
	sy := f.Sync()
	ce := f.Close()
	if n != len(data) || we != nil || modeErr != nil || sy != nil || ce != nil || securefs.SyncDirectory(r) != nil {
		t.Fatal("native receipt publication")
	}
	t.Log("ANV_TRUSTED_APPLICATION_NATIVE_OVERLAP_PASS")
}
