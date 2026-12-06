package remotework

import (
	"bytes"
	"errors"
)

const sshStderrPrefixLimit = 512

// SSHStderrPrefixFacts describes at most 512 bytes from the FIRST rejected SSH
// stderr Write, not the probe's own stderr or a causal history. Classes identify
// literal prefix shapes, not proven emitters. No raw bytes are retained.
type SSHStderrPrefixFacts struct {
	Kind              string `json:"kind"`
	Class             string `json:"class"`
	PrefixBytes       int    `json:"prefix_bytes"`
	PrefixSHA256      string `json:"prefix_sha256"`
	CoveredFirstWrite bool   `json:"covered_first_write"`
}

func closedSSHStderrClass(class string) string {
	switch class {
	case "worker-record-complete", "worker-record-partial", "generic-anv", "sudo-lecture", "sudo-warning", "pam-session-warning", "session-home-warning", "shell-warning", "go-runtime-prefix", "go-http-log-prefix", "go-standard-log-prefix", "other":
		return class
	}
	return "other"
}

func (f *SSHStderrPrefixFacts) valid() bool {
	return f != nil && f.Kind == "anv-ssh-rejected-prefix-1" && closedSSHStderrClass(f.Class) == f.Class && f.PrefixBytes >= 1 && f.PrefixBytes <= sshStderrPrefixLimit && digestString(f.PrefixSHA256, 64) && (f.CoveredFirstWrite || f.PrefixBytes == sshStderrPrefixLimit)
}

// AgentStderrPrefixObservation returns a copy of failure-only bounded metadata.
// It does not alter the original stage/accessor/Error/Unwrap or grant authority.
func AgentStderrPrefixObservation(err error) *SSHStderrPrefixFacts {
	var failure *agentFailure
	if !errors.As(err, &failure) || failure == nil || !failure.stderrSeen || !failure.stderrPrefix.valid() {
		return nil
	}
	copy := *failure.stderrPrefix
	return &copy
}

func rejectedSSHStderrPrefix(firstWrite []byte) *SSHStderrPrefixFacts {
	if len(firstWrite) == 0 {
		return nil
	}
	covered := len(firstWrite) <= sshStderrPrefixLimit
	prefix := firstWrite[:min(len(firstWrite), sshStderrPrefixLimit)]
	return &SSHStderrPrefixFacts{"anv-ssh-rejected-prefix-1", classifySSHStderrPrefix(prefix), len(prefix), hash(prefix), covered}
}

func classifySSHStderrPrefix(prefix []byte) string {
	if parseWorkerFailureChunk(prefix) != nil {
		return "worker-record-complete"
	}
	if bytes.HasPrefix(prefix, []byte(workerFailurePrefix)) && !bytes.Contains(prefix, []byte{'\n'}) {
		// The full marker is present but its record is incomplete within the
		// bounded prefix. This does not assert that later bytes would be valid.
		return "worker-record-partial"
	}
	// Only fixed leading line breaks are ignored for prefix classification;
	// the hash and byte count still cover the exact original bounded bytes.
	p := bytes.TrimLeft(prefix, "\r\n")
	classes := []struct {
		class    string
		prefixes []string
	}{
		{"generic-anv", []string{"ANV: "}},
		{"sudo-lecture", []string{"We trust you have received the usual lecture"}},
		{"sudo-warning", []string{"sudo: "}},
		{"pam-session-warning", []string{"PAM: ", "pam_unix(sshd:session): ", "pam_systemd(sshd:session): ", "pam_env(sshd:session): ", "sshd: "}},
		{"session-home-warning", []string{"Could not chdir to home directory ", "This account is currently not available.\n"}},
		{"shell-warning", []string{"sh: ", "bash: ", "dash: ", "/bin/sh: ", "/bin/bash: ", "/usr/bin/sh: ", "/usr/bin/bash: "}},
		{"go-runtime-prefix", []string{"fatal error: ", "panic: ", "runtime: ", "runtime/cgo: ", "SIGSEGV: ", "SIGABRT: "}},
		{"go-http-log-prefix", []string{"http: ", "http2: "}},
	}
	for _, candidate := range classes {
		for _, marker := range candidate.prefixes {
			if bytes.HasPrefix(p, []byte(marker)) {
				return candidate.class
			}
		}
	}
	if standardLogPrefix(p) {
		if bytes.HasPrefix(p[20:], []byte("http: ")) || bytes.HasPrefix(p[20:], []byte("http2: ")) {
			return "go-http-log-prefix"
		}
		return "go-standard-log-prefix"
	}
	return "other"
}

func standardLogPrefix(p []byte) bool {
	if len(p) < 20 || p[4] != '/' || p[7] != '/' || p[10] != ' ' || p[13] != ':' || p[16] != ':' || p[19] != ' ' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return true
}
