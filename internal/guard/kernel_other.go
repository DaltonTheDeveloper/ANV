//go:build !linux

package guard

import "os"

func measureKernel(int, string, *os.File, *kernelIdentity, bool) (kernelMeasurement, error) {
	return kernelMeasurement{}, Err
}
func openKernelVolume(*podmanServiceRoot, string) (*os.File, error) { return nil, Err }
func verifyKernelIdentity(kernelIdentity) error                     { return Err }
func kernelNamespaceMapping(int) error                              { return Err }
