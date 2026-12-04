//go:build linux

package guard

import (
	"bytes"
	"regexp"

	"golang.org/x/sys/unix"
)

var bootEpochForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n$`)

func nativeJournalEpoch() (string, error) {
	r, e := kernelRoot("/proc/sys/kernel/random", unix.PROC_SUPER_MAGIC)
	if e != nil {
		return "", Err
	}
	defer r.Close()
	b, e := kernelRead(r, "boot_id", 64)
	if e != nil || !bootEpochForm.Match(b) || !bytes.HasSuffix(b, []byte{'\n'}) {
		return "", Err
	}
	return serviceDigest(append([]byte("ANV-NATIVE-BOOT-EPOCH-1\n"), b...)), nil
}
