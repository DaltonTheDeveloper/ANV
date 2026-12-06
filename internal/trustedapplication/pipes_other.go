//go:build !linux

package trustedapplication

import "io"

func applicationWorkerPipes(io.Reader, io.Writer) (io.ReadCloser, io.WriteCloser, error) {
	return nil, nil, Err
}
