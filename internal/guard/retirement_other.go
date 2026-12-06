//go:build !linux

package guard

func captureNativeRetirement(v2Binding, string, kernelIdentity, kernelLifetime) (retirementLocator, error) {
	return retirementLocator{}, Err
}
func observeNativeRetirement(retirementLocator) (retirementObservation, error) {
	return retirementObservation{}, Err
}
