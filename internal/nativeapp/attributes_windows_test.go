package nativeapp

import (
	"os"
	"testing"
)

func TestNativeApplicationAttributeRefusalRetainsSource(t *testing.T) {
	value := []byte("[ZoneTransfer]\r\nZoneId=3\r\n")
	checkApplicationAttributeRefusal(t, func(path string) error { return os.WriteFile(path+":Zone.Identifier", value, 0600) }, func(path string) bool {
		result, e := os.ReadFile(path + ":Zone.Identifier")
		return e == nil && string(result) == string(value)
	})
}
