package guard

import (
	"strconv"
	"strings"
)

const onlineProcessClaimKind = "anv-online-cleanup-pidfs-incarnation-1"
const onlineProcessKernelProfile = "linux-64-pidfs-monotonic-6.14-1"

type onlineProcessIdentityRefusal struct{ stage string }

func (e *onlineProcessIdentityRefusal) Error() string {
	return "guard refused: online cleanup process identity: " + e.stage
}
func (*onlineProcessIdentityRefusal) Unwrap() error { return Err }

func onlineProcessRefused(stage string) error {
	switch stage {
	case "platform", "kernel-profile", "epoch", "descriptor", "descriptor-flags", "pidfs-type", "unique-mount",
		"namespace", "claim", "process-open", "process-missing", "process-incarnation", "process-association",
		"not-live", "descriptor-close", "witness-closed", "retirement-poll":
		return &onlineProcessIdentityRefusal{stage}
	}
	return errOnlinePolicy
}

// This is a claim captured before intake, not a live Work/session capability.
// Only a separately qualified native reopen can create a cleanup-only witness.
// Nothing here grants execution, data access, guest result or patch authority.
type onlineProcessClaim struct {
	Kind      string `json:"kind"`
	Profile   string `json:"kernel_profile"`
	Boot      string `json:"boot_epoch"`
	Namespace string `json:"pid_namespace"`
	Mount     uint64 `json:"unique_mount_id"`
	Device    uint64 `json:"device"`
	Inode     uint64 `json:"process_inode"`
	TGID      int    `json:"original_tgid"`
}

func onlinePIDNamespace(value string) bool {
	if !strings.HasPrefix(value, "pid:[") || !strings.HasSuffix(value, "]") {
		return false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(value, "pid:["), "]")
	n, e := strconv.ParseUint(raw, 10, 64)
	return e == nil && n > 0 && strconv.FormatUint(n, 10) == raw
}

func (c onlineProcessClaim) valid() bool {
	return c.Kind == onlineProcessClaimKind && c.Profile == onlineProcessKernelProfile &&
		regexpContainerID(c.Boot) && onlinePIDNamespace(c.Namespace) && c.Mount != 0 &&
		c.Device != 0 && c.Inode > 1 && c.TGID > 0 && int64(c.TGID) <= 2147483647
}
