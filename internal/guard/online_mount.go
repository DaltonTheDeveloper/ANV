package guard

import (
	"strconv"
	"strings"
)

func validateOnlineAuthMount(raw []byte, mountID uint64, device string) error {
	if len(raw) == 0 || len(raw) > 1<<20 || mountID == 0 || device == "" {
		return errOnlinePolicy
	}
	found := false
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(l) < 6 || len(r) != 3 {
			return errOnlinePolicy
		}
		if strings.HasPrefix(l[4], onlineAuthMount+"/") {
			return errOnlinePolicy
		}
		if l[4] != onlineAuthMount {
			continue
		}
		if found || len(l) != 6 || l[0] != strconv.FormatUint(mountID, 10) || l[2] != device || l[3] != "/" || r[0] != "tmpfs" || r[1] != "tmpfs" {
			return errOnlinePolicy
		}
		flags, e := kernelOptions(l[5])
		if e != nil {
			return errOnlinePolicy
		}
		for _, flag := range []string{"rw", "nosuid", "nodev", "noexec"} {
			if _, ok := flags[flag]; !ok {
				return errOnlinePolicy
			}
		}
		if _, ok := flags["ro"]; ok {
			return errOnlinePolicy
		}
		super, e := kernelOptions(r[2])
		mode, me := strconv.ParseUint(super["mode"], 8, 32)
		if e != nil || me != nil || mode != 0700 || super["uid"] != "65534" || super["gid"] != "65534" || (super["size"] != "16384k" && super["size"] != "16m" && super["size"] != "16777216") {
			return errOnlinePolicy
		}
		found = true
	}
	if !found {
		return errOnlinePolicy
	}
	return nil
}
