package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

func TestPodmanCapabilityCommandExactDispatchAndOutcome(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	for _, mode := range []string{"success", "refusal", "cancel", "cancel-output", "short-output", "output-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var output bytes.Buffer
			var writer io.Writer = &output
			sentinel := errors.New("output refused")
			if mode == "short-output" {
				writer = cleanupShortWriter{}
			}
			if mode == "output-error" {
				writer = cleanupFailWriter{sentinel}
			}
			if mode == "cancel-output" {
				writer = capabilityCancelWriter{cancel: cancel}
			}
			refusal := &guard.PodmanWorkRefusal{Transaction: strings.Repeat("b", 32)}
			calls := 0
			e := runPodmanCapabilityCheck(ctx, []string{"backend-check-changes", image}, "state", "profile", writer, func(c context.Context, p, s, i string) error {
				calls++
				deadline, ok := c.Deadline()
				if p != "profile" || s != "state" || i != image || !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 2*time.Minute {
					t.Fatal("capability dispatch/context changed")
				}
				if mode == "refusal" {
					return refusal
				}
				if mode == "cancel" {
					cancel()
				}
				return nil
			})
			if calls != 1 || (mode == "success") != (e == nil) {
				t.Fatal("capability route/result", e, calls)
			}
			if mode == "success" && output.String() != podmanCapabilityMessage {
				t.Fatal("wrong status", output.String())
			}
			if mode != "success" && output.Len() != 0 {
				t.Fatal("failure announced capability")
			}
			if mode == "refusal" && e != refusal || mode == "short-output" && e != io.ErrShortWrite || mode == "output-error" && e != sentinel {
				t.Fatal("original outcome lost", e)
			}
		})
	}
}

type capabilityCancelWriter struct{ cancel context.CancelFunc }

func (w capabilityCancelWriter) Write(b []byte) (int, error) { w.cancel(); return len(b), nil }

func TestPodmanCapabilityClosedOwnerGrammar(t *testing.T) {
	image := "sha256:" + strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"--podman-profile", "profile", "backend-check-changes", image},
		{"--runtime-state", "state", "backend-check-changes", image},
		{"--runtime-state", "state", "--podman-profile", "profile", "backend-check-changes", image, "/agent-program"},
		{"--runtime-state", "state", "--podman-profile", "profile", "--key-file", "must-not-open", "backend-check-changes", image},
		{"--key-file", "must-not-open", "backend-check-changes", image},
		{"--runtime-state", "state", "--podman-profile", "profile", "backend-check-changes", "mutable:tag"},
	} {
		var out bytes.Buffer
		if e := run(context.Background(), args, workPlanNoRead{}, &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid capability route", args, e)
		}
	}
	file := filepath.Join(t.TempDir(), "must-not-create.json")
	if e := run(context.Background(), []string{"work-plan", file, "backend-check-changes", image}, workPlanNoRead{}, io.Discard); e == nil {
		t.Fatal("capability became saved agent command")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := runPodmanCapabilityCheck(ctx, []string{"backend-check-changes", image}, "state", "profile", io.Discard, func(context.Context, string, string, string) error {
		t.Fatal("cancelled capability dispatched")
		return nil
	}); e == nil {
		t.Fatal("cancelled capability accepted")
	}
}
