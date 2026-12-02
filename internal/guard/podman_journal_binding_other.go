//go:build !linux

package guard

func nativeJournalEpoch() (string, error) { return "", Err }
