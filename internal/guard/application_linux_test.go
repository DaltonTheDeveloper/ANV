//go:build linux

package guard

import (
	"context"
	"encoding/json"
	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestApplicationPIDFDReapedTerminal(t *testing.T) {
	for _, tc := range []struct {
		n      int
		events int16
		want   bool
	}{{1, 1, true}, {1, 17, true}, {0, 0, false}, {1, 0, false}, {1, 16, false}, {1, 8, false}, {1, 32, false}, {1, 25, false}, {1, 65, false}, {0, 1, false}, {2, 1, false}} {
		if applicationTerminalEvents(tc.n, tc.events) != tc.want {
			t.Fatal("terminal mask policy")
		}
	}
	fd := -1
	cmd := exec.Command(os.Args[0], "-test.run=^TestApplicationExitHelper$")
	cmd.Env = []string{"ANV_APPLICATION_EXIT_HELPER=yes", "ANV_APPLICATION_EXIT_MODE=zero"}
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
	if cmd.Start() != nil {
		t.Fatal("owned original child pidfd")
	}
	waited := false
	defer func() {
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
		if unix.Close(fd) != nil {
			t.Error("original child pidfd close")
		}
	}()
	if fd < 3 {
		t.Fatal("owned original child pidfd descriptor")
	}
	var before int16
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(p, 0)
		if e != nil {
			t.Fatal("owned child poll")
		}
		if n == 1 {
			before = p[0].Revents
			break
		}
		time.Sleep(time.Millisecond)
	}
	if before != 1 || !applicationTerminalEvents(1, before) {
		t.Fatal("original zombie terminal control")
	}
	e := cmd.Wait()
	waited = true
	if e != nil {
		t.Fatal("owned child normal wait")
	}
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, e := unix.Poll(p, 0)
	if e != nil || p[0].Revents != 17 || !applicationTerminalEvents(n, p[0].Revents) {
		t.Fatal("original reaped terminal control")
	}
}

func TestApplicationNoPullOrValueArguments(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	nonce := strings.Repeat("b", 32)
	args, e := applicationArgs(image, nonce)
	if e != nil {
		t.Fatal(e)
	}
	counts := map[string]int{}
	for _, a := range args {
		counts[a]++
		if strings.Contains(a, "APP_A=") || strings.Contains(a, "--env-file") || strings.Contains(a, "--mount") || strings.Contains(a, "--volume") {
			t.Fatal("value or filesystem delivery in create args")
		}
	}
	for _, a := range []string{"--pull=never", "--network=none", "--interactive", "--attach=stdin", "--attach=stdout", "--attach=stderr", "--log-driver=none", "--entrypoint=" + aa.BootstrapPath, image} {
		if counts[a] != 1 {
			t.Fatal("missing exact enforcement argument")
		}
	}
	if args[len(args)-1] != image {
		t.Fatal("mutable appended command")
	}
}

func TestApplicationExitHelper(t *testing.T) {
	if os.Getenv("ANV_APPLICATION_EXIT_HELPER") == "yes" {
		switch os.Getenv("ANV_APPLICATION_EXIT_MODE") {
		case "zero":
			os.Exit(0)
		case "one":
			os.Exit(1)
		case "sleep":
			time.Sleep(5 * time.Second)
			os.Exit(0)
		}
		os.Exit(2)
	}
}
func TestApplicationTerminalActorIdentity(t *testing.T) {
	for _, mode := range []string{"zero", "one", "sleep"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if mode == "sleep" {
				ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
			}
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestApplicationExitHelper$")
			cmd.Env = []string{"ANV_APPLICATION_EXIT_HELPER=yes", "ANV_APPLICATION_EXIT_MODE=" + mode}
			e := cmd.Run()
			if mode == "sleep" {
				if applicationExit(cmd.ProcessState, e, 1, false) == nil {
					t.Fatal("signal exit accepted")
				}
				return
			}
			code := 0
			if mode == "one" {
				code = 1
			}
			if applicationExit(cmd.ProcessState, e, code, code == 0) != nil {
				t.Fatal("normal actor")
			}
			if applicationExit(cmd.ProcessState, e, 1-code, code == 0) == nil || applicationExit(cmd.ProcessState, e, code, code != 0) == nil {
				t.Fatal("mismatched terminal accepted")
			}
		})
	}
}

func applicationInspectionFixture(t *testing.T) (map[string]any, string, string, string, string) {
	r, cid, tx, image, _, _ := changesInspection(t)
	manifest := strings.Repeat("d", 64)
	r["Name"] = "/anv-application-" + tx
	r["Path"] = aa.BootstrapPath
	r["Args"] = []string{}
	r["Mounts"] = []any{}
	c := r["Config"].(map[string]any)
	c["Image"] = image
	c["Env"] = []string{aa.FixedPATH}
	c["WorkingDir"] = "/"
	c["Entrypoint"] = []string{aa.BootstrapPath}
	c["Cmd"] = nil
	c["Labels"] = map[string]string{"org.anv.application": tx, "org.anv.manifest.sha256": manifest}
	for _, name := range []string{"OpenStdin", "StdinOnce", "AttachStdin", "AttachStdout", "AttachStderr"} {
		c[name] = true
	}
	c["Tty"] = false
	h := r["HostConfig"].(map[string]any)
	h["Mounts"] = []any{}
	h["LogConfig"] = map[string]any{"Type": "none", "Config": map[string]string{}}
	h["AutoRemove"] = false
	s := r["State"].(map[string]any)
	s["Paused"] = false
	s["ExitCode"] = 0
	s["Status"] = "running"
	return r, cid, tx, image, manifest
}
func TestApplicationDockerDomainInspection(t *testing.T) {
	for _, name := range []string{"positive", "env", "mount", "network", "tty", "stdinonce", "missing-tty", "missing-running", "label", "log", "argv", "image", "status", "false-status"} {
		t.Run(name, func(t *testing.T) {
			r, cid, tx, image, manifest := applicationInspectionFixture(t)
			c := r["Config"].(map[string]any)
			h := r["HostConfig"].(map[string]any)
			s := r["State"].(map[string]any)
			switch name {
			case "env":
				c["Env"] = []string{aa.FixedPATH, "APP_A=must-not-enter-metadata"}
			case "mount":
				r["Mounts"] = []any{map[string]any{"Type": "bind", "Source": "/private", "Destination": "/application"}}
			case "network":
				h["NetworkMode"] = "bridge"
			case "tty":
				c["Tty"] = true
			case "stdinonce":
				c["StdinOnce"] = false
			case "missing-tty":
				delete(c, "Tty")
			case "missing-running":
				delete(s, "Running")
			case "label":
				c["Labels"] = map[string]string{"org.anv.run": tx}
			case "log":
				h["LogConfig"] = map[string]string{"Type": "json-file"}
			case "argv":
				r["Path"] = "/bin/sh"
			case "image":
				r["Image"] = "sha256:" + strings.Repeat("0", 64)
			case "status":
				s["Status"] = "paused"
			case "false-status":
				s["Status"] = false
			}
			raw, _ := json.Marshal([]any{r})
			_, e := applicationInspect(raw, cid, tx, image, manifest, true)
			if (e == nil) != (name == "positive") {
				t.Fatal("inspection oracle", e)
			}
		})
	}
}
