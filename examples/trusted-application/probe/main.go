// The public synthetic probe is built before any per-run values exist. It is
// image-only: direct host use refuses before touching or displaying an env.
package main

import (
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

func probeArguments(args []string) (string, string, time.Duration, bool) {
	if len(args) != 4 && len(args) != 6 || args[0] != "--case" || args[2] != "--challenge" || (args[1] != "A" && args[1] != "B") || !applicationapproval.Nonce(args[3]) {
		return "", "", 0, false
	}
	hold := 0
	if len(args) == 6 {
		if args[4] != "--hold-ms" {
			return "", "", 0, false
		}
		parsed, err := strconv.Atoi(args[5])
		if err != nil || parsed < 0 || parsed > 60000 || strconv.Itoa(parsed) != args[5] {
			return "", "", 0, false
		}
		hold = parsed
	}
	return args[1], args[3], time.Duration(hold) * time.Millisecond, true
}

func syntheticValue(which, challenge string) string {
	if which == "A" {
		return "ANV synthetic A\nchallenge=" + challenge + "\r\nmultiline=α雪🙂\n"
	}
	return "ANV synthetic B\r\nchallenge=" + challenge + "\nmultiline=β水🚀\r\n"
}

func selectedEnvironment(environment []string, which, challenge string) bool {
	if len(environment) != 2 {
		return false
	}
	expected := map[string]string{"PATH": strings.TrimPrefix(applicationapproval.FixedPATH, "PATH="), "APP_" + which: syntheticValue(which, challenge)}
	seen := make(map[string]bool)
	for _, item := range environment {
		name, value, found := strings.Cut(item, "=")
		wanted, exists := expected[name]
		if !found || !exists || seen[name] || value != wanted {
			return false
		}
		seen[name] = true
	}
	return len(seen) == 2
}

func nullStandardIO() bool {
	null, err := os.Stat("/dev/null")
	if err != nil || null.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	for _, file := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 || !os.SameFile(null, info) {
			return false
		}
	}
	var one [1]byte
	n, err := os.Stdin.Read(one[:])
	return n == 0 && err == io.EOF
}

func main() {
	which, challenge, hold, valid := probeArguments(os.Args[1:])
	if !valid || runtime.GOOS != "linux" || os.Getppid() != 1 || os.Getuid() != 65534 || os.Geteuid() != 65534 || os.Getgid() != 65534 || os.Getegid() != 65534 {
		os.Exit(1)
	}
	if cwd, err := os.Getwd(); err != nil || cwd != "/" || !nullStandardIO() {
		os.Exit(1)
	}
	environment := os.Environ()
	correct := selectedEnvironment(environment, which, challenge)
	// Deliberately attempt disclosure only AFTER the actual kernel null-device
	// identity check. No value is printed to a host terminal or outcome stream.
	for _, file := range []*os.File{os.Stdout, os.Stderr} {
		for _, item := range environment {
			raw := []byte(item + "\n")
			n, err := file.Write(raw)
			clear(raw)
			if err != nil || n != len(item)+1 {
				os.Exit(1)
			}
		}
	}
	if !correct {
		os.Exit(1)
	}
	// The worker must provide a real native child/container witness for any
	// overlapping untrusted-agent control. This sleep is not a liveness receipt.
	time.Sleep(hold)
	if !selectedEnvironment(os.Environ(), which, challenge) {
		os.Exit(1)
	}
	os.Exit(0)
}
