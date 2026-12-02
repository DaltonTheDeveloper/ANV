package guard

import (
	"bytes"
	"context"
	"io"
	"strings"
)

// CheckChanges uses only generated public bytes and an absent optional path.
// It exercises the same live capture/cleanup path without a project or vault.
func CheckChanges(ctx context.Context, image string) error {
	data := []byte("ANV reviewed workspace capability control\n")
	r, e := WorkChangesWithState(ctx, "", image, map[string][]byte{"capability.txt": data}, []string{"capability.txt", "optional.txt"}, []string{"/bin/sleep", "0"}, bytes.NewReader(nil), io.Discard, io.Discard)
	if e != nil {
		return e
	}
	if r.ExitCode != 0 || len(r.Files) != 1 || !bytes.Equal(r.Files["capability.txt"], data) {
		return Err
	}
	return nil
}

// WorkChangesWithState collects only a separately reviewed candidate union.
// Missing entries are observations, not deletion permission; the caller must
// apply the unchanged snapshot-bound change plan before publishing any patch.
func WorkChangesWithState(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out, stderr io.Writer) (WorkResult, error) {
	if !nativeChangesSupported() {
		return WorkResult{}, workRefused("reviewed changes require native rootful Linux operator")
	}
	if !imageID.MatchString(image) {
		return WorkResult{}, Err
	}
	if !validChangeCandidates(files, candidates) {
		return WorkResult{}, workRefused("reviewed workspace candidates")
	}
	return workWithOptions(ctx, state, image, files, candidates, argv, in, out, stderr, false)
}

func WorkChangesPTYWithState(ctx context.Context, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out, stderr io.Writer) (WorkPTYResult, error) {
	if !nativeChangesSupported() {
		return WorkPTYResult{}, workRefused("reviewed changes require native rootful Linux operator")
	}
	if !imageID.MatchString(image) {
		return WorkPTYResult{}, Err
	}
	if !validChangeCandidates(files, candidates) {
		return WorkPTYResult{}, workRefused("reviewed workspace candidates")
	}
	r, e := workWithOptions(ctx, state, image, files, candidates, argv, in, out, stderr, true)
	if e != nil {
		return WorkPTYResult{}, e
	}
	return WorkPTYResult{Files: r.Files}, nil
}

func validChangeCandidates(files map[string][]byte, candidates []string) bool {
	if len(files) == 0 || len(files) > 128 || len(candidates) < len(files) || len(candidates) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range candidates {
		parts := strings.Split(p, "/")
		if !workPath(p) || len(p) > 4096 || len(parts) > 32 || seen[p] {
			return false
		}
		for _, c := range parts {
			if len(c) > 255 {
				return false
			}
		}
		seen[p] = true
	}
	for p := range files {
		if !seen[p] {
			return false
		}
	}
	return true
}
