//go:build !linux

package guard

import "context"

func CheckOnlineOwnerPlatform() error { return errOnlinePolicy }
func (*onlineSession) begin(context.Context, runtimeClient, *nativeChangesSession, string, string, string) error {
	return errOnlinePolicy
}
func (*onlineSession) install(context.Context, string) error     { return errOnlinePolicy }
func (*onlineSession) deliverAuth(context.Context, string) error { return errOnlinePolicy }
func (*onlineSession) fence(context.Context, bool) error         { return errOnlinePolicy }
func (*onlineSession) finish() error                             { return errOnlinePolicy }
func (*onlineSession) quarantine() error                         { return errOnlinePolicy }
