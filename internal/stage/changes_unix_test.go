//go:build !windows

package stage

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewedChangesSocketIsNotAbsence(t *testing.T) {
	for _, name := range []string{"hello.txt", "added.txt"} {
		t.Run(name, func(t *testing.T) {
			s, _ := reviewedSnapshot(t, map[string][]byte{"hello.txt": []byte("before\n")})
			plan := reviewedPlan(t, s, []string{"added.txt"}, []string{"hello.txt"})
			// Unix socket path limits require a deliberately short owned fixture.
			modified, e := os.MkdirTemp("", "anv-ch-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(modified)
			if name == "added.txt" {
				if e := os.WriteFile(filepath.Join(modified, "hello.txt"), []byte("before\n"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := s.ExportChanges(plan, modified); e != nil {
				t.Fatal("positive absence prelude", e)
			}
			listener, e := net.Listen("unix", filepath.Join(modified, name))
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			info, e := os.Lstat(filepath.Join(modified, name))
			if e != nil || info.Mode()&os.ModeSocket == 0 {
				t.Fatal("socket fixture not established")
			}
			if patch, e := s.ExportChanges(plan, modified); e == nil || len(patch) != 0 {
				t.Fatal("socket became absent/create/delete authority")
			}
		})
	}
}
