package guard

import (
	"bytes"
	"context"
	"io"
)

// Check exercises the admitted offline workspace path using only generated
// public text. It takes no key, original, snapshot or project directory. A
// passing result also requires normal exact container/volume cleanup.
func Check(ctx context.Context, image string) error {
	data := []byte("ANV synthetic capability control\n")
	result, e := Work(ctx, image, map[string][]byte{"anv-capability.txt": data}, []string{"/bin/sleep", "0"}, bytes.NewReader(nil), io.Discard, io.Discard)
	if e != nil {
		return e
	}
	if result.ExitCode != 0 || len(result.Files) != 1 || !bytes.Equal(result.Files["anv-capability.txt"], data) {
		return Err
	}
	return nil
}
