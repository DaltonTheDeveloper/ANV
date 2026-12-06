package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

func changeList(value string) []string {
	if value == "-" {
		return nil
	}
	return strings.Split(value, ",")
}

func runChanges(ctx context.Context, args []string, out io.Writer) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	load := stage.Load
	project := args[0] == "project-change-plan" || args[0] == "project-export-changes"
	planCommand := args[0] == "change-plan" || args[0] == "project-change-plan"
	expected := 7
	if planCommand {
		expected = 6
	}
	if project {
		expected++
	}
	if len(args) != expected {
		return stage.Err
	}
	if project {
		public, e := readPlan(args[1])
		if e != nil || len(public) != ed25519.PublicKeySize {
			return stage.Err
		}
		load = func(snapshot, expected string) (*stage.Snapshot, error) {
			return stage.LoadProjected(snapshot, expected, ed25519.PublicKey(public))
		}
		args = append([]string{args[0]}, args[2:]...)
	}
	if planCommand {
		baseline, e := load(args[1], args[2])
		if e != nil {
			return e
		}
		raw, e := baseline.NewChangePlan(changeList(args[4]), changeList(args[5]))
		if e != nil {
			return e
		}
		// Preserve the retained snapshot/public-projection contract through
		// publication; the plan grants output permission, not new source intake.
		if _, e = load(args[1], args[2]); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = writeNew(args[3], raw); e != nil {
			return e
		}
		h := sha256.Sum256(raw)
		_, e = fmt.Fprintln(out, hex.EncodeToString(h[:]))
		return e
	}
	baseline, e := load(args[1], args[3])
	if e != nil {
		return e
	}
	raw, e := readPlan(args[4])
	if e != nil {
		return e
	}
	plan, e := baseline.LoadChangePlan(raw, args[5])
	if e != nil {
		return e
	}
	patch, e := baseline.ExportChangesContext(ctx, plan, args[2])
	if e != nil {
		return e
	}
	baseline, e = load(args[1], args[3])
	if e != nil {
		return e
	}
	raw, e = readPlan(args[4])
	if e != nil {
		return e
	}
	if _, e = baseline.LoadChangePlan(raw, args[5]); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = writeNew(args[6], patch); e != nil {
		return e
	}
	_, e = fmt.Fprintln(out, "manual review patch exported (text-100644 convention; original modes unverified)")
	return e
}
