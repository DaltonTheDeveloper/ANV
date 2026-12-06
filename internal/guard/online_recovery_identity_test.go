package guard

import (
	"strings"
	"testing"
)

func TestOnlineCleanupProcessClaimClosedIdentity(t *testing.T) {
	valid := onlineProcessClaim{Kind: "anv-online-cleanup-pidfs-incarnation-1", Profile: "linux-64-pidfs-monotonic-6.14-1", Boot: strings.Repeat("a", 64),
		Namespace: "pid:[4026531836]", Mount: 1234, Device: 42, Inode: 9876, TGID: 123}
	if !valid.valid() {
		t.Fatal("well-formed descriptive claim refused")
	}
	tooLarge := int64(2147483648)
	for _, mutate := range []func(*onlineProcessClaim){
		func(c *onlineProcessClaim) { c.Kind = "anv-direct-online-workspace-1" },
		func(c *onlineProcessClaim) { c.Profile = "unknown" },
		func(c *onlineProcessClaim) { c.Boot = strings.Repeat("A", 64) },
		func(c *onlineProcessClaim) { c.Namespace = "pid:[01]" },
		func(c *onlineProcessClaim) { c.Namespace = "pid:[18446744073709551616]" },
		func(c *onlineProcessClaim) { c.Namespace = "net:[4026531836]" },
		func(c *onlineProcessClaim) { c.Mount = 0 },
		func(c *onlineProcessClaim) { c.Device = 0 },
		func(c *onlineProcessClaim) { c.Inode = 0 },
		func(c *onlineProcessClaim) { c.TGID = 0 },
		func(c *onlineProcessClaim) { c.TGID = -1 },
		func(c *onlineProcessClaim) { c.TGID = int(tooLarge) },
	} {
		c := valid
		mutate(&c)
		if c.valid() {
			t.Fatal("malformed or mismatched identity accepted")
		}
	}
}

func TestOnlineCleanupProcessCapabilityFailureIsClosed(t *testing.T) {
	private := "synthetic-private-path-or-credential-not-for-errors"
	if strings.Contains(onlineProcessRefused(private).Error(), private) {
		t.Fatal("unknown native failure input was rendered")
	}
	for _, stage := range []string{"pidfs-type", "unique-mount", "process-open", "process-incarnation", "retirement-poll"} {
		if !strings.HasSuffix(onlineProcessRefused(stage).Error(), "online cleanup process identity: "+stage) {
			t.Fatal("required capability failure did not retain its closed stage")
		}
	}
}
