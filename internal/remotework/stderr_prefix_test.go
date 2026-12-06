package remotework

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRemoteAgentRejectedPrefixClosedClassesAndBound(t *testing.T) {
	record := WorkerFailureRecord(workerFailureAt("source-free-capability", nil))
	for _, test := range []struct{ prefix, class string }{
		{string(record), "worker-record-complete"},
		{workerFailurePrefix + `{"kind":`, "worker-record-partial"},
		{"ANV_REMOTE_WORKER_", "other"},
		{"ANV_REMOTE_WORKER_FAILURE malformed\n", "other"},
		{"ANV: private /private/path", "generic-anv"},
		{"\nWe trust you have received the usual lecture from the local administrator", "sudo-lecture"},
		{"sudo: unable to resolve host private-host: private message", "sudo-warning"},
		{"PAM: private session error", "pam-session-warning"},
		{"pam_unix(sshd:session): private session error", "pam-session-warning"},
		{"Could not chdir to home directory /private/home: private message", "session-home-warning"},
		{"bash: /private/path: private error", "shell-warning"},
		{"fatal error: private runtime detail", "go-runtime-prefix"},
		{"panic: private panic", "go-runtime-prefix"},
		{"runtime: private detail", "go-runtime-prefix"},
		{"http: private HTTP warning", "go-http-log-prefix"},
		{"2026/12/04 17:22:34 http: private HTTP warning", "go-http-log-prefix"},
		{"2026/12/04 17:22:34 private standard log", "go-standard-log-prefix"},
		{"2026/12/04 17:22", "other"},
		{"su", "other"}, {"ANV:", "other"}, {"panic", "other"},
		{"\x1b[31msudo: private escaped warning", "other"},
		{"sk-private-unknown-message", "other"},
	} {
		facts := rejectedSSHStderrPrefix([]byte(test.prefix))
		if !facts.valid() || facts.Class != test.class || facts.PrefixBytes != min(len(test.prefix), 512) || facts.PrefixSHA256 != hash([]byte(test.prefix[:min(len(test.prefix), 512)])) || facts.CoveredFirstWrite != (len(test.prefix) <= 512) {
			t.Fatal("closed bounded prefix observation mismatch", test.class)
		}
		raw, e := json.Marshal(facts)
		if e != nil || bytes.Contains(raw, []byte("private")) || bytes.Contains(raw, []byte("sk-")) {
			t.Fatal("prefix metadata leaked body/path/hostname")
		}
	}
	for _, size := range []int{1, 511, 512, 513, 8192} {
		data := bytes.Repeat([]byte{'x'}, size)
		facts := rejectedSSHStderrPrefix(data)
		if !facts.valid() || facts.PrefixBytes != min(size, 512) || facts.PrefixSHA256 != hash(data[:min(size, 512)]) || facts.CoveredFirstWrite != (size <= 512) {
			t.Fatal("first Write coverage/digest bound changed")
		}
		if size > 512 {
			data[len(data)-1] = 'y'
			if rejectedSSHStderrPrefix(data).PrefixSHA256 != facts.PrefixSHA256 {
				t.Fatal("hash read beyond 512-byte prefix")
			}
		}
	}
	if rejectedSSHStderrPrefix(nil) != nil {
		t.Fatal("empty input observed")
	}
}

type prefixCloseConn struct {
	net.Conn
	close func() error
}

func (c prefixCloseConn) Close() error { return c.close() }

func TestRemoteAgentRejectedPrefixCloseBeforeInspectionNoJoinOrAlias(t *testing.T) {
	var seen atomic.Bool
	var worker atomic.Pointer[WorkerFailureFacts]
	var prefix atomic.Pointer[SSHStderrPrefixFacts]
	first := []byte("sudo: private synthetic message")
	closes := 0
	conn := prefixCloseConn{close: func() error {
		closes++
		if closes == 1 {
			if prefix.Load() != nil || worker.Load() != nil {
				t.Fatal("metadata published before immediate close")
			}
			// Deliberately mutate the caller-owned buffer in the inert Close hook.
			// The resulting hash/class proves inspection, too, follows Close.
			copy(first, []byte("panic: "))
		}
		return nil
	}}
	w := agentRejectSSHStderr{conn: conn, seen: &seen, worker: &worker, prefix: &prefix}
	if n, e := w.Write(nil); n != 0 || e != nil || seen.Load() || closes != 0 || prefix.Load() != nil {
		t.Fatal("zero Write changed sink/observation")
	}
	if n, e := w.Write(first); n != 0 || !errors.Is(e, Err) || closes != 1 || prefix.Load() == nil || prefix.Load().Class != "go-runtime-prefix" || prefix.Load().PrefixSHA256 != hash(first) {
		t.Fatal("inspection preceded rejection or sink changed")
	}
	frozen := *prefix.Load()
	copy(first, bytes.Repeat([]byte{'x'}, len(first)))
	_, _ = w.Write([]byte("ANV: later private stderr"))
	if closes != 2 || *prefix.Load() != frozen {
		t.Fatal("later chunk joined/overwrote retained raw-free facts")
	}
	err := &agentFailure{refusal: &Refusal{Nonce: strings.Repeat("a", 32)}, stage: "ssh-extended-stderr", clientStage: "ready-frame", stderrSeen: true, stderrPrefix: prefix.Load()}
	copy := AgentStderrPrefixObservation(err)
	if copy == nil || *copy != frozen || !errors.Is(err, Err) || err.Error() != err.refusal.Error() {
		t.Fatal("failure accessor/error contract changed")
	}
	copy.Class = "private mutation"
	if again := AgentStderrPrefixObservation(err); again == nil || *again != frozen {
		t.Fatal("observation aliased retained state")
	}
	for _, bad := range []SSHStderrPrefixFacts{
		{Kind: "private", Class: "other", PrefixBytes: 1, PrefixSHA256: hash([]byte{'x'}), CoveredFirstWrite: true},
		{Kind: frozen.Kind, Class: "private", PrefixBytes: 1, PrefixSHA256: hash([]byte{'x'}), CoveredFirstWrite: true},
		{Kind: frozen.Kind, Class: "other", PrefixBytes: 513, PrefixSHA256: hash([]byte{'x'}), CoveredFirstWrite: true},
		{Kind: frozen.Kind, Class: "other", PrefixBytes: 1, PrefixSHA256: "private", CoveredFirstWrite: true},
		{Kind: frozen.Kind, Class: "other", PrefixBytes: 1, PrefixSHA256: hash([]byte{'x'}), CoveredFirstWrite: false},
	} {
		err.stderrPrefix = &bad
		if AgentStderrPrefixObservation(err) != nil {
			t.Fatal("malformed prefix observation escaped")
		}
	}
	var partialSeen atomic.Bool
	var partial atomic.Pointer[SSHStderrPrefixFacts]
	p := agentRejectSSHStderr{conn: prefixCloseConn{close: func() error { return nil }}, seen: &partialSeen, prefix: &partial}
	_, _ = p.Write([]byte("su"))
	_, _ = p.Write([]byte("do: private remainder"))
	if partial.Load() == nil || partial.Load().Class != "other" || partial.Load().PrefixBytes != 2 || partial.Load().PrefixSHA256 != hash([]byte("su")) {
		t.Fatal("partial unknown prefix accumulated or acquired class")
	}
}
