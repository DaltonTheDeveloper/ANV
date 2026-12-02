//go:build !linux

package guard

import "os/exec"

func serviceProfileNamespace(string) bool { return false }

func serviceTrustedParents(string) bool                { return false }
func serviceNativeArchitecture() bool                  { return false }
func serviceSocketOwned(string) bool                   { return false }
func startControlledService(*exec.Cmd) (func(), error) { return nil, Err }
