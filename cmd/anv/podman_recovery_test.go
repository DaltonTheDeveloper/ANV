package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
)

func TestPodmanRecoveryCommandRoutingAndOutcome(t *testing.T) {
	image, tx := "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 32)
	for _, mode := range []string{"success", "refusal", "cancel-after-cleanup", "output-error", "short-output"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out bytes.Buffer
			var writer io.Writer = &out
			writeFailure := errors.New("synthetic owner output failure")
			if mode == "output-error" {
				writer = cleanupFailWriter{writeFailure}
			}
			if mode == "short-output" {
				writer = cleanupShortWriter{}
			}
			calls := 0
			e := runPodmanCleanupRecovery(ctx, []string{"work-recover", image, tx}, "private-state", "private-profile", writer, func(ctx context.Context, profile, state, gotImage, gotTX string) error {
				calls++
				if !reflect.DeepEqual([]string{profile, state, gotImage, gotTX}, []string{"private-profile", "private-state", image, tx}) {
					t.Fatal("wrong explicit recovery authority")
				}
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 2*time.Minute {
					t.Fatal("missing bounded recovery context")
				}
				if mode == "refusal" {
					return guard.Err
				}
				if mode == "cancel-after-cleanup" {
					cancel()
				}
				return nil
			})
			if calls != 1 {
				t.Fatal("cleanup retried", calls)
			}
			if mode == "success" {
				if e != nil || out.String() != "Podman cleanup-only recovery completed for transaction "+tx+"; no files, output or guest status recovered\n" {
					t.Fatal("cleanup-only owner receipt", e)
				}
			} else if e == nil || out.Len() != 0 || mode == "output-error" && !errors.Is(e, writeFailure) || mode == "short-output" && !errors.Is(e, io.ErrShortWrite) {
				t.Fatal("failure produced receipt or lost output error", e)
			}
		})
	}
}

func TestPodmanRecoveryCommandInvalidRoutesNeverReadInput(t *testing.T) {
	image, tx := "sha256:"+strings.Repeat("a", 64), strings.Repeat("b", 32)
	for _, args := range [][]string{
		{"work-recover", image, tx},
		{"--runtime-state", "state", "work-recover", image, tx},
		{"--podman-profile", "profile", "work-recover", image, tx},
		{"--runtime-state", "state", "--podman-profile", "profile", "work-recover"},
		{"--runtime-state", "state", "--podman-profile", "profile", "--key-file", "must-not-open", "work-recover", image, tx},
		{"--key-file", "must-not-open", "work-recover", image, tx},
		{"--runtime-state", "state", "--podman-profile", "profile", "work-recover", image, tx, "extra"},
	} {
		var out bytes.Buffer
		if e := run(context.Background(), args, rejectingOwnerInput{}, &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid recovery route", args, e)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := runPodmanCleanupRecovery(ctx, []string{"work-recover", image, tx}, "state", "profile", io.Discard, func(context.Context, string, string, string, string) error {
		t.Fatal("cancelled command reached cleanup")
		return nil
	}); e == nil {
		t.Fatal("cancelled recovery accepted")
	}
}

type cleanupFailWriter struct{ err error }

func (w cleanupFailWriter) Write([]byte) (int, error) { return 0, w.err }

type cleanupShortWriter struct{}

func (cleanupShortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }
