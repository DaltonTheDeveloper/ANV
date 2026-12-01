package securefs

import (
	"bytes"
	"os"
	"os/exec"
)

// macOS allow ACLs may grant access beyond POSIX mode bits. Refuse all extended
// ACLs, including inherited entries, instead of pretending chmod removed them.
// Query the pinned descriptor through the native system tool with fixed locale.
func privateACL(f *os.File) bool {
	return inspectACL("/bin/ls", f)
}

func inspectACL(tool string, f *os.File) bool {
	c := exec.Command(tool, "-ldeL", "/dev/fd/3")
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	c.ExtraFiles = []*os.File{f}
	b, e := c.Output()
	return e == nil && len(bytes.Split(bytes.TrimSpace(b), []byte{'\n'})) == 1
}

// Only a newly-created empty directory is changed. Existing owner storage is
// validated without changing its ACL or deleting anything.
func preparePrivateACL(name string) bool {
	c := exec.Command("/bin/chmod", "-N", name)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	return c.Run() == nil
}
