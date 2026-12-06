package guard

import (
	"context"
	"testing"
)

func TestRetainedCustodyPoliciesAndClosedSession(t *testing.T) {
	owner := nativeDirIdentity{Inode: 7, Mode: 0040700, UID: 0}
	child := nativeDirIdentity{Inode: 8, Mode: 0040700, UID: 65534, GID: 65534}
	if !owner.approved(false) || owner.approved(true) || !child.approved(true) || child.approved(false) {
		t.Fatal("native directory role policy control")
	}
	for _, field := range []string{"inode", "type", "special", "mode", "uid", "gid"} {
		bad := child
		switch field {
		case "inode":
			bad.Inode = 0
		case "type":
			bad.Mode = 0100700
		case "special":
			bad.Mode |= 01000
		case "mode":
			bad.Mode = 0040755
		case "uid":
			bad.UID = 0
		case "gid":
			bad.GID = 0
		}
		if bad.approved(true) {
			t.Fatal("foreign native parent admitted", field)
		}
	}
	for _, mode := range []uint32{0040777, 0040720, 0041700, 0100700} {
		bad := owner
		bad.Mode = mode
		if bad.approved(false) {
			t.Fatal("mutable/special native ancestor admitted")
		}
	}
	var absent *kernelSession
	absent.close()
	if absent.held(context.Background()) == nil {
		t.Fatal("nil custody admitted")
	}
	s := &kernelSession{}
	s.close()
	s.close()
	if _, e := s.check(context.Background(), false); e == nil {
		t.Fatal("closed custody admitted")
	}
}
