//go:build !linux

package guard

import (
	"io"
	"os"
)

type workTerminal struct{ input, output *os.File }

func prepareWorkTerminal(io.Reader, io.Writer) (*workTerminal, error) { return nil, Err }
func (*workTerminal) finish() error                                   { return Err }
