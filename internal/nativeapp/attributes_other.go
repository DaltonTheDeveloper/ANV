//go:build !linux && !darwin && !windows

package nativeapp

import "os"

func applicationAttributes(*os.File) error { return Err }
