//go:build !linux

package guard

import "os"

func nativeFrozenCandidate(*os.File, string) (*os.File, frozenFileIdentity, error) {
	return nil, frozenFileIdentity{}, Err
}
func nativeFrozenCurrent(*os.File, string, *os.File, frozenFileIdentity) error { return Err }
