package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/remotework"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestReadyProbeStopsBeforeAnyProviderAuth(t *testing.T) {
	for _, mode := range []string{"positive", "no-callback", "twice", "success", "result", "bad-nonce", "expired", "changed-binding"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			currentCalls := 0
			current := func() bool { currentCalls++; return mode != "changed-binding" || currentCalls < 2 }
			value, e := observe(ctx, func(_ context.Context, readAuth func() (guard.LimitedProviderAuth, error)) (remotework.Completed, error) {
				if mode == "expired" {
					cancel()
				}
				if mode != "no-callback" {
					a, stop := readAuth()
					if stop != stopBeforeAuth || a.Purpose != "" || a.Provider != "" || a.Token != nil {
						t.Fatal("probe supplied authentication or failed open")
					}
					if mode == "twice" {
						readAuth()
					}
				}
				if mode == "success" {
					return remotework.Completed{}, nil
				}
				if mode == "result" {
					return remotework.Completed{Result: remotework.Result{Files: map[string][]byte{"unusable": []byte("public")}}}, &remotework.Refusal{Nonce: strings.Repeat("a", 32)}
				}
				nonce := strings.Repeat("a", 32)
				if mode == "bad-nonce" {
					nonce = "arbitrary-untrusted-worker-text"
				}
				return remotework.Completed{}, &remotework.Refusal{Nonce: nonce}
			}, current)
			if mode == "positive" {
				if e != nil || !value.SameConnectionCapabilityReached || value.AuthCallbackCount != 1 || !value.RunAgentRefused || value.ProviderAuthSupplied || value.PublicRequestSent || value.AgentExecuted || value.ResultAuthority || value.CleanupAuthority || value.FullProductCompletion {
					t.Fatal("closed preauth-only outcome", e)
				}
			} else if e == nil || value.Marker != "" {
				t.Fatal("failed/ambiguous probe promoted", mode)
			}
		})
	}
}

func TestReadyProbeClosedInputsAndTransportDomain(t *testing.T) {
	base, e := filepath.Abs(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	args := []string{"--profile", filepath.Join(base, "profile.json"), "--profile-sha", strings.Repeat("a", 64), "--image", "sha256:" + strings.Repeat("b", 64), "--policy", filepath.Join(base, "policy.json"), "--policy-sha", strings.Repeat("c", 64)}
	if _, e = parse(args); e != nil {
		t.Fatal("closed flags positive")
	}
	for _, mode := range []string{"extra", "auth-input", "duplicate", "relative", "digest"} {
		bad := append([]string{}, args...)
		switch mode {
		case "extra":
			bad = append(bad, "extra")
		case "auth-input":
			bad[0] = "--auth-file"
		case "duplicate":
			bad[6] = "--profile"
		case "relative":
			bad[1] = "relative"
		case "digest":
			bad[3] = strings.Repeat("A", 64)
		}
		if _, e = parse(bad); e == nil {
			t.Fatal("open probe grammar accepted", mode)
		}
	}
	key := struct {
		Kind string `json:"kind"`
		Seed []byte `json:"seed"`
	}{"anv-remote-worker-transport-key-1", bytes.Repeat([]byte{1}, 32)}
	raw, _ := json.Marshal(key)
	if !transportKey(raw) {
		t.Fatal("tagged synthetic transport key refused")
	}
	for _, kind := range []string{"project-vault", "signer-key", "anv-separate-limited-agent-auth-1"} {
		key.Kind = kind
		bad, _ := json.Marshal(key)
		if transportKey(bad) {
			t.Fatal("other key role accepted")
		}
	}
}

func TestReadyProbeFileBindingRevalidation(t *testing.T) {
	base := filepath.Join(t.TempDir(), "owner")
	if securefs.MkdirPrivate(base) != nil {
		t.Fatal("private fixture")
	}
	name := filepath.Join(base, "pinned.json")
	f, e := securefs.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if n, e := f.Write([]byte("synthetic-public-input")); e != nil || n != 22 {
		t.Fatal("fixture write")
	}
	if f.Close() != nil {
		t.Fatal("fixture close")
	}
	raw, b, e := readFile(name, 1024, true)
	if e != nil || !b.current() {
		t.Fatal("private bound read", e)
	}
	clear(raw)
	if os.WriteFile(name, []byte("changed-public-input"), 0600) != nil {
		t.Fatal("fixture mutation")
	}
	if b.current() {
		t.Fatal("changed file accepted as current")
	}
	alias := filepath.Join(base, "hardlink")
	if e = os.Link(name, alias); e != nil {
		t.Skip("native hardlink fixture unavailable")
	}
	if _, _, e = readFile(name, 1024, true); e == nil {
		t.Fatal("shared key/profile inode accepted")
	}
}
