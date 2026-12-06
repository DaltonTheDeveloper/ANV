package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"github.com/DaltonTheDeveloper/ANV/internal/nativeapp"
)

// These are keyless owner preparation commands. They neither authorize nor
// execute an application and are not admitted by an agent work-plan parser.
func runNativeApplicationBundle(ctx context.Context, args []string, out io.Writer) error {
	if ctx.Err() != nil || len(args) != 3 {
		return nativeapp.Err
	}
	var message string
	switch args[0] {
	case "app-stage":
		manifest, e := nativeapp.Stage(args[1], args[2])
		if e != nil {
			return e
		}
		encoded, e := json.Marshal(manifest)
		if e != nil {
			return nativeapp.Err
		}
		message = fmt.Sprintf("owner-private application bundle staged: sha256=%x; execution and credential delivery unsupported\n", sha256.Sum256(encoded))
	case "app-check":
		if !canonicalWorkDigest(args[2]) {
			return nativeapp.Err
		}
		bundle, e := nativeapp.Open(args[1])
		if e != nil {
			return e
		}
		digest := bundle.Digest()
		closed := bundle.Close()
		if closed != nil || digest != args[2] {
			return nativeapp.Err
		}
		message = "owner-private application bundle matches reviewed digest; execution and credential delivery unsupported\n"
	default:
		return nativeapp.Err
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	n, e := io.WriteString(out, message)
	if e != nil {
		return e
	}
	if n != len(message) {
		return io.ErrShortWrite
	}
	return ctx.Err()
}
