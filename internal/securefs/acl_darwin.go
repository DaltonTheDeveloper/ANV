//go:build darwin && cgo

package securefs

/*
#include <sys/types.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/fcntl.h>
#include <errno.h>

// Query the pinned inode through native descriptor APIs. /dev/fd path listings
// do not reliably report its extended ACL and are not privacy evidence.
static int anv_no_extended_acl(int fd) {
    filesec_t security = filesec_init();
    if (security == NULL) return 0;
    struct stat metadata;
    if (fstatx_np(fd, &metadata, security) != 0) {
        filesec_free(security); return 0;
    }
    int present = 0;
    if (filesec_query_property(security, FILESEC_ACL, &present) != 0) {
        filesec_free(security); return 0;
    }
    if (!present) { filesec_free(security); return 1; }
    acl_t acl = NULL;
    if (filesec_get_property(security, FILESEC_ACL, &acl) != 0 || acl == NULL) {
        filesec_free(security); return 0;
    }
    filesec_free(security);
    if (acl_valid(acl) != 0) { acl_free(acl); return 0; }
    acl_entry_t entry;
    errno = 0;
    int result = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
    int empty = result == -1 && errno == EINVAL;
    acl_free(acl);
    return empty;
}
*/
import "C"

import (
	"os"
	"os/exec"
)

// macOS allow ACLs may grant access beyond POSIX mode bits. Refuse all extended
// ACLs, including inherited entries, instead of pretending chmod removed them.
// Query the pinned descriptor using the system ACL API, never a path listing.
func privateACL(f *os.File) bool {
	return queryACL(int(f.Fd()))
}

func queryACL(fd int) bool { return C.anv_no_extended_acl(C.int(fd)) == 1 }

// Only a newly-created empty directory is changed. Existing owner storage is
// validated without changing its ACL or deleting anything.
func preparePrivateACL(name string) bool {
	c := exec.Command("/bin/chmod", "-N", name)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return c.Run() == nil
}
