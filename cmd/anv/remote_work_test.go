package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestRemoteOwnerClosedGrammarAndSavedPlan(t *testing.T) {
	base := t.TempDir()
	profile := filepath.Join(base, "missing-profile.json")
	for _, command := range []string{"project-work-changes", "project-work-changes-pty", "work-changes", "work-changes-pty"} {
		args := append([]string{"remote-work", profile, strings.Repeat("a", 64)}, syntheticWorkPlanArgs(t, command)...)
		if validRemoteWorkArgs(args) != (command == "project-work-changes") {
			t.Fatal("remote command grammar")
		}
		if command != "project-work-changes" {
			if e := run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
				t.Fatal("legacy/PTY accepted")
			}
			continue
		}
		raw, e := encodeOwnerWorkPlan(args)
		if e != nil {
			t.Fatal("remote saved public intent", e)
		}
		p, e := decodeOwnerWorkPlan(raw, workPlanDigest(raw))
		if e != nil || strings.Join(p.Args, "\x00") != strings.Join(args, "\x00") {
			t.Fatal("remote exact intent")
		}
		for _, prefix := range [][]string{{"--key-file", filepath.Join(base, "key")}, {"--runtime-state", filepath.Join(base, "state")}, {"--podman-profile", profile}} {
			if e := run(context.Background(), append(prefix, args...), workPlanNoRead{}, &bytes.Buffer{}); e == nil {
				t.Fatal("outer authority override")
			}
		}
	}
	for _, args := range [][]string{{"remote-worker", "wrong-config"}, {"remote-check", profile, strings.Repeat("a", 64), "bad-image"}, {"remote-keygen"}, {"remote-work", profile, "bad-digest", "project-work-changes"}} {
		if run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}) == nil {
			t.Fatal("closed remote input")
		}
	}
	// Local input checking for saved remote work never opens a profile or key.
	f := newChangeWorkFixture(t, true, false, false)
	args := append([]string{"remote-work", profile, strings.Repeat("a", 64)}, f.args...)
	var out bytes.Buffer
	if checkOwnerWorkPlan(context.Background(), ownerWorkPlan{1, workPlanKind, args}, &out) != nil || out.String() != ownerWorkPlanCheckMessage {
		t.Fatal("remote local public preflight")
	}
}

type remoteCancelOutput struct{ cancel context.CancelFunc }

func (w remoteCancelOutput) Write(b []byte) (int, error) { w.cancel(); return len(b), nil }

func TestRemoteOwnerKeygenIgnoresStdinAndRetainsOnOutputFailure(t *testing.T) {
	for _, cancelOutput := range []bool{false, true} {
		base := filepath.Join(t.TempDir(), "private")
		if securefs.MkdirPrivate(base) != nil {
			t.Fatal("private fixture")
		}
		name := filepath.Join(base, "transport.key")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var out bytes.Buffer
		var writer io.Writer = &out
		if cancelOutput {
			writer = remoteCancelOutput{cancel}
		}
		e := run(ctx, []string{"remote-keygen", name}, workPlanNoRead{}, writer)
		if cancelOutput && e == nil || !cancelOutput && (e != nil || !strings.HasPrefix(out.String(), "ssh-ed25519 ")) {
			t.Fatal("keygen outcome", e)
		}
		before, e := os.ReadFile(name)
		if e != nil || len(before) <= 32 {
			t.Fatal("domain-tagged key retained")
		}
		if e := run(context.Background(), []string{"remote-keygen", name}, workPlanNoRead{}, &bytes.Buffer{}); e == nil {
			t.Fatal("key overwritten")
		}
		after, _ := os.ReadFile(name)
		if !bytes.Equal(before, after) {
			t.Fatal("original key changed")
		}
	}
}

func TestRemoteSetupProfileClosedGrammarAndOutputFailureRetention(t *testing.T) {
	for _, mode := range []string{"success", "cancel-output", "short-output"} {
		t.Run(mode, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "owner")
			if securefs.MkdirPrivate(base) != nil {
				t.Fatal("private root")
			}
			key := filepath.Join(base, "transport.key")
			public, e := remotework.Keygen(key)
			if e != nil {
				t.Fatal(e)
			}
			d := remotework.Description{Kind: "anv-public-worker-description-1", Machine: strings.Repeat("a", 32), Boot: "11111111-2222-3333-4444-555555555555", Architecture: "arm64", WorkerSHA256: strings.Repeat("b", 64), ConfigSHA256: strings.Repeat("c", 64), Backend: "podman", Image: "sha256:" + strings.Repeat("d", 64)}
			raw, e := json.Marshal(d)
			if e != nil {
				t.Fatal(e)
			}
			description := filepath.Join(base, "description.json")
			f, e := securefs.OpenFile(description, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Fatal(e)
			}
			n, we := f.Write(raw)
			ce := f.Close()
			if n != len(raw) || we != nil || ce != nil {
				t.Fatal("description fixture")
			}
			name := filepath.Join(base, "profile.json")
			hash := sha256.Sum256(raw)
			args := []string{"remote-profile", name, key, "127.0.0.1:2222", "root", strings.Fields(public)[1], description, hex.EncodeToString(hash[:])}
			for _, bad := range [][]string{args[:len(args)-1], append(append([]string{}, args...), "extra"), {"remote-describe", "wrong-config"}} {
				if run(context.Background(), bad, workPlanNoRead{}, &bytes.Buffer{}) == nil {
					t.Fatal("open setup grammar")
				}
			}
			if _, e := os.Lstat(name); !os.IsNotExist(e) {
				t.Fatal("bad grammar wrote a profile")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var output bytes.Buffer
			var writer io.Writer = &output
			if mode == "cancel-output" {
				writer = remoteCancelOutput{cancel}
			}
			if mode == "short-output" {
				writer = remoteSetupShortWriter{}
			}
			e = run(ctx, args, workPlanNoRead{}, writer)
			if mode == "success" && (e != nil || !strings.HasPrefix(output.String(), "remote profile digest: ")) || mode != "success" && e == nil {
				t.Fatal("setup output outcome", e)
			}
			before, e := os.ReadFile(name)
			if e != nil || len(before) == 0 {
				t.Fatal("new profile not retained")
			}
			if run(context.Background(), args, workPlanNoRead{}, &bytes.Buffer{}) == nil {
				t.Fatal("profile overwrite")
			}
			after, _ := os.ReadFile(name)
			if !bytes.Equal(before, after) {
				t.Fatal("profile changed on failed retry")
			}
		})
	}
}

type remoteSetupShortWriter struct{}

func (remoteSetupShortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestRemoteFinalBindingBeforePatchPublication(t *testing.T) {
	for _, reject := range []bool{false, true} {
		f := newChangeWorkFixture(t, true, false, false)
		calls := 0
		final := 0
		sentinel := errors.New("changed remote owner binding")
		work := func(_ context.Context, _ string, _ string, files map[string][]byte, _ []string, _ []string, _ io.Reader, _ io.Writer, _ bool) (map[string][]byte, *int, error) {
			calls++
			files["main.txt"] = []byte("after\n")
			delete(files, "gone.txt")
			files["new.txt"] = []byte("new\n")
			files["empty.txt"] = []byte{}
			return files, new(int), nil
		}
		e := runWorkChangesUsingFinal(context.Background(), f.args, workPlanNoRead{}, &bytes.Buffer{}, "", work, func() error {
			final++
			if reject {
				return sentinel
			}
			return nil
		})
		if calls != 1 || final != 1 {
			t.Fatal("closed final boundary not reached exactly once")
		}
		if reject {
			if e != sentinel {
				t.Fatal("binding refusal lost")
			}
			if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
				t.Fatal("changed binding published patch")
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(f.patch)
			if e != nil || !bytes.Contains(raw, []byte("+after\n")) {
				t.Fatal("positive reviewed patch missing")
			}
		}
		before, e := os.ReadFile(filepath.Join(f.source, "main.txt"))
		if e != nil || string(before) != "before\n" {
			t.Fatal("host original modified")
		}
	}
	if (remotework.Completed{}).Current() {
		t.Fatal("zero remote completion forged current binding")
	}
	f := newChangeWorkFixture(t, true, false, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	work := func(_ context.Context, _ string, _ string, files map[string][]byte, _ []string, _ []string, _ io.Reader, _ io.Writer, _ bool) (map[string][]byte, *int, error) {
		return files, new(int), nil
	}
	e := runWorkChangesUsingFinal(ctx, f.args, workPlanNoRead{}, &bytes.Buffer{}, "", work, func() error { cancel(); return nil })
	if !errors.Is(e, context.Canceled) {
		t.Fatal("final binding check cancellation lost")
	}
	if _, e := os.Stat(f.patch); !os.IsNotExist(e) {
		t.Fatal("cancelled final binding published patch")
	}
}
