//go:build !linux

package guard

import "context"

type nativeChangesSession struct{}

func nativeChangesSupported() bool { return false }
func prepareNativeChanges(context.Context, runtimeClient) (*nativeChangesSession, error) {
	return nil, Err
}
func (*nativeChangesSession) close() error { return Err }
func (*nativeChangesSession) capture(context.Context, string, string, string, string, string) error {
	return Err
}
func (*nativeChangesSession) current(context.Context, bool) error { return Err }
func (*nativeChangesSession) collect(context.Context, []string) (map[string][]byte, error) {
	return nil, Err
}
