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
	for _, mode := range []string{"success", "short-parent", "long-parent", "refusal", "cancel", "cancel-output", "short-output", "output-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var parentDeadline time.Time
			if mode == "short-parent" || mode == "long-parent" {
				duration := 30 * time.Second
				if mode == "long-parent" {
					duration = 2 * time.Hour
				}
				parentDeadline = time.Now().Add(duration)
				var stop context.CancelFunc
				ctx, stop = context.WithDeadline(ctx, parentDeadline)
				defer stop()
			}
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
			started := time.Now()
			var childContext context.Context
			e := runPodmanCapabilityCheck(ctx, []string{"backend-check-changes", image}, "state", "profile", writer, func(c context.Context, p, s, i string) error {
				calls++
				childContext = c
				deadline, ok := c.Deadline()
				if p != "profile" || s != "state" || i != image || !ok || time.Until(deadline) <= 0 {
					t.Fatal("capability dispatch/context changed")
				}
				if mode == "short-parent" {
					if !deadline.Equal(parentDeadline) {
						t.Fatal("capability extended the earlier parent deadline")
					}
				} else if deadline.Before(started.Add(30*time.Minute)) || deadline.After(time.Now().Add(30*time.Minute)) {
					t.Fatal("capability did not use the bounded reviewed Work session budget")
				}
				if mode == "refusal" {
					return refusal
				}
				if mode == "cancel" {
					cancel()
				}
				return nil
			})
			success := mode == "success" || mode == "short-parent" || mode == "long-parent"
			if calls != 1 || success != (e == nil) {
				t.Fatal("capability route/result", e, calls)
			}
			if childContext == nil || childContext.Err() != context.Canceled {
				t.Fatal("capability child context outlived the call")
			}
			if success && output.String() != podmanCapabilityMessage {
				t.Fatal("wrong status", output.String())
			}
			if !success && output.Len() != 0 {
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
