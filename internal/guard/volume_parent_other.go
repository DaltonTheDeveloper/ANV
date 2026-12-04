//go:build !linux

package guard

func captureVolumeParent(*podmanServiceRoot, string) (volumeParentCustody, error) { return nil, Err }
