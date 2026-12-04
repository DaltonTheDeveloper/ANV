//go:build !linux && !darwin && !windows

package ownerterminal

func openNative() (nativeTerminal, error) { return nil, Err }
