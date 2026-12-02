//go:build !linux

package guard

import "os"

func measureKernel(int, string, *os.File, *kernelIdentity, bool) (kernelMeasurement, kernelLifetime, error) {
	return kernelMeasurement{}, nil, Err
}
func openKernelVolume(*podmanServiceRoot, string) (*os.File, error)  { return nil, Err }
func kernelVolumeCurrent(*podmanServiceRoot, string, *os.File) error { return Err }
func verifyKernelIdentity(kernelIdentity) error                      { return Err }
func kernelNamespaceMapping(int) error                               { return Err }
