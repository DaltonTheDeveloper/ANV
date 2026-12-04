package stage

import "testing"

func TestReviewedChangePathsAreCopiedAndBound(t *testing.T) {
	s, _ := reviewedSnapshot(t, map[string][]byte{"main.txt": []byte("before\n")})
	plan := reviewedPlan(t, s, []string{"new.txt"}, nil)
	paths, e := s.ChangePaths(plan)
	if e != nil || len(paths) != 2 {
		t.Fatal("validated union missing", e)
	}
	paths[0] = "outside.txt"
	again, e := s.ChangePaths(plan)
	if e != nil || again[0] == "outside.txt" {
		t.Fatal("returned path slice mutated authority")
	}
	other, _ := reviewedSnapshot(t, map[string][]byte{"main.txt": []byte("different\n")})
	for _, p := range []*ChangePlan{nil, {}, plan} {
		if _, e := other.ChangePaths(p); e == nil {
			t.Fatal("unbound path authority accepted")
		}
	}
}
