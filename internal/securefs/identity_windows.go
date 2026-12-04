package securefs

import (
	"fmt"
	"os"
)

func Identity(f *os.File) (string, error) {
	i, ok := fileInfo(f)
	if !ok {
		return "", Err
	}
	return fmt.Sprintf("windows:%d:%d:%d", i.VolumeSerialNumber, i.FileIndexHigh, i.FileIndexLow), nil
}
