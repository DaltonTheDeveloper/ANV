package stage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
)

const changePlanLimit = 65536

type changeManifest struct {
	Version        int      `json:"version"`
	Snapshot       string   `json:"snapshot"`
	ModeConvention string   `json:"mode_convention"`
	Create         []string `json:"create"`
	Delete         []string `json:"delete"`
}

// ChangePlan contains validated, snapshot-bound output permissions. It cannot
// establish that an unselected path is absent in the owner's original tree.
// Text mode100644 headers are a convention, not an original-mode observation.
type ChangePlan struct {
	snapshot string
	paths    []string
	allowed  map[string]bool
	remove   map[string]bool
}

func (s *Snapshot) fingerprint() string {
	if s == nil || len(s.files) == 0 {
		return ""
	}
	raw, e := json.Marshal(s.manifest)
	if e != nil {
		return ""
	}
	return digest(raw)
}

// NewChangePlan creates canonical public bytes for separate owner review. It
// never reads additional source files or supplies any secret/key to an agent.
func (s *Snapshot) NewChangePlan(create, remove []string) ([]byte, error) {
	if s.fingerprint() == "" || len(s.files)+len(create) > 128 || len(remove) > len(s.files) {
		return nil, Err
	}
	c, d := append([]string{}, create...), append([]string{}, remove...)
	sort.Strings(c)
	sort.Strings(d)
	m := changeManifest{1, s.fingerprint(), "text-100644", c, d}
	raw, e := json.Marshal(m)
	if e != nil {
		return nil, Err
	}
	if _, e = s.LoadChangePlan(raw, digest(raw)); e != nil {
		return nil, e
	}
	return raw, nil
}

func portableChangePath(p string) bool {
	rootComponent := strings.SplitN(p, "/", 2)[0]
	if strings.EqualFold(rootComponent, manifestName) || strings.EqualFold(rootComponent, attestationName) {
		return false
	}
	if p == ".anv" {
		return true
	}
	if !valid(p) || len(p) > 4096 {
		return false
	}
	parts := strings.Split(p, "/")
	if len(parts) > 32 {
		return false
	}
	for _, c := range parts {
		if len(c) > 255 || strings.HasSuffix(c, ".") {
			return false
		}
		base := strings.ToUpper(strings.SplitN(c, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
			len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
			return false
		}
	}
	return true
}

type changeNode struct {
	name     string
	file     bool
	children map[string]*changeNode
}

func (n *changeNode) insert(p string) bool {
	for _, component := range strings.Split(p, "/") {
		if n.file {
			return false
		}
		if n.children == nil {
			n.children = map[string]*changeNode{}
		}
		key := strings.ToLower(component)
		child := n.children[key]
		if child == nil {
			child = &changeNode{name: component}
			n.children[key] = child
		} else if child.name != component {
			return false
		}
		n = child
	}
	if n.file || len(n.children) != 0 {
		return false
	}
	n.file = true
	return true
}

// LoadChangePlan requires exact canonical bytes and the separately retained
// owner digest. Unknown fields, null lists and aliases do not gain authority.
func (s *Snapshot) LoadChangePlan(raw []byte, expected string) (*ChangePlan, error) {
	if len(raw) == 0 || len(raw) > changePlanLimit || digest(raw) != expected || s.fingerprint() == "" {
		return nil, Err
	}
	var m changeManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&m) != nil || m.Version != 1 || m.Snapshot != s.fingerprint() || m.ModeConvention != "text-100644" || m.Create == nil || m.Delete == nil {
		return nil, Err
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, raw) || len(m.Create)+len(s.files) > 128 || len(m.Delete) > len(s.files) {
		return nil, Err
	}
	plan := &ChangePlan{snapshot: m.Snapshot, allowed: map[string]bool{}, remove: map[string]bool{}}
	for p := range s.files {
		plan.allowed[p] = true
	}
	for i, p := range m.Create {
		if !portableChangePath(p) || p == ".anv" || plan.allowed[p] || i > 0 && m.Create[i-1] >= p {
			return nil, Err
		}
		plan.allowed[p] = true
	}
	for i, p := range m.Delete {
		if _, ok := s.files[p]; !ok || p == ".anv" || i > 0 && m.Delete[i-1] >= p {
			return nil, Err
		}
		plan.remove[p] = true
	}
	for p := range plan.allowed {
		plan.paths = append(plan.paths, p)
	}
	sort.Strings(plan.paths)
	var tree changeNode
	for _, p := range plan.paths {
		if !portableChangePath(p) || !tree.insert(p) {
			return nil, Err
		}
	}
	return plan, nil
}

func (s *Snapshot) boundChanges(plan *ChangePlan) bool {
	return plan != nil && plan.snapshot != "" && plan.snapshot == s.fingerprint()
}

// ChangePaths returns a copy of the already validated, snapshot-bound output
// union. It grants no additional source intake or host filesystem authority.
func (s *Snapshot) ChangePaths(plan *ChangePlan) ([]string, error) {
	if !s.boundChanges(plan) {
		return nil, Err
	}
	return append([]string(nil), plan.paths...), nil
}

// PatchChanges renders untrusted candidate bytes; it never applies the patch.
// Empty-present and absent are distinct. All-authorized deletion is valid.
func (s *Snapshot) PatchChanges(plan *ChangePlan, edits map[string][]byte) ([]byte, error) {
	if !s.boundChanges(plan) || len(edits) > len(plan.paths) {
		return nil, Err
	}
	total := 0
	for p, b := range edits {
		if !plan.allowed[p] || len(b) > maxFile || !text(b) || p == ".anv" && !references(b) {
			return nil, Err
		}
		total += len(b)
		if total > 16*maxFile {
			return nil, Err
		}
	}
	var patch bytes.Buffer
	for _, p := range plan.paths {
		old, before := s.files[p]
		new, after := edits[p]
		if before && !after && !plan.remove[p] {
			return nil, Err
		}
		if !before && !after || before && after && bytes.Equal(old, new) {
			continue
		}
		fmt.Fprintf(&patch, "diff --git a/%s b/%s\n", p, p)
		a, b := "a/"+p, "b/"+p
		if !before {
			patch.WriteString("new file mode 100644\n")
			a = "/dev/null"
		} else if !after {
			patch.WriteString("deleted file mode 100644\n")
			b = "/dev/null"
		}
		// Git extended headers alone express an empty create/delete. A zero
		// hunk would be invalid; mode is a convention, never a mode guard.
		if len(old) == 0 && len(new) == 0 {
			continue
		}
		fmt.Fprintf(&patch, "--- %s\n+++ %s\n", a, b)
		ac, bc := bytes.Count(old, []byte{'\n'}), bytes.Count(new, []byte{'\n'})
		as, bs := 1, 1
		if ac == 0 {
			as = 0
		}
		if bc == 0 {
			bs = 0
		}
		fmt.Fprintf(&patch, "@@ -%d,%d +%d,%d @@\n", as, ac, bs, bc)
		for _, side := range []struct {
			prefix string
			data   []byte
		}{{"-", old}, {"+", new}} {
			if len(side.data) != 0 {
				for _, line := range strings.Split(strings.TrimSuffix(string(side.data), "\n"), "\n") {
					fmt.Fprintln(&patch, side.prefix+line)
				}
			}
		}
	}
	return patch.Bytes(), nil
}

func changeCandidate(root *os.Root, p string) ([]byte, bool, error) {
	parts := strings.Split(p, "/")
	for i := range parts {
		info, e := root.Lstat(strings.Join(parts[:i+1], "/"))
		if errors.Is(e, fs.ErrNotExist) {
			return nil, false, nil
		}
		if e != nil || info.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !info.IsDir() || i == len(parts)-1 && !info.Mode().IsRegular() {
			return nil, false, Err
		}
	}
	b, e := read(root, p)
	return b, true, e
}

// Read at most the declared children plus one per directory. WalkDir would
// collect/sort an unbounded listing before its callback could reject it.
func checkChangeTree(ctx context.Context, root *os.Root, plan *ChangePlan) error {
	dirs := map[string]map[string]bool{".": {}}
	for _, candidate := range plan.paths {
		parent := "."
		parts := strings.Split(candidate, "/")
		for i, name := range parts {
			directory := i < len(parts)-1
			dirs[parent][name] = directory
			if parent == "." {
				parent = name
			} else {
				parent += "/" + name
			}
			if directory && dirs[parent] == nil {
				dirs[parent] = map[string]bool{}
			}
		}
	}
	queue := []string{"."}
	for index := 0; index < len(queue); index++ {
		if e := ctx.Err(); e != nil {
			return e
		}
		p := queue[index]
		before, e := root.Lstat(p)
		if e != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			return Err
		}
		f, e := root.Open(p)
		if e != nil {
			return Err
		}
		opened, statErr := f.Stat()
		entries, readErr := f.ReadDir(len(dirs[p]) + 1)
		valid := statErr == nil && os.SameFile(before, opened) && len(entries) <= len(dirs[p])
		if readErr == nil {
			extra, e := f.ReadDir(1)
			valid = valid && len(extra) == 0 && e == io.EOF
		} else {
			valid = valid && readErr == io.EOF && len(entries) == 0
		}
		if f.Close() != nil || !valid {
			return Err
		}
		after, e := root.Lstat(p)
		if e != nil || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, after) {
			return Err
		}
		for _, entry := range entries {
			directory, known := dirs[p][entry.Name()]
			if !known || directory != entry.IsDir() || !directory && !entry.Type().IsRegular() {
				return Err
			}
			if directory {
				child := entry.Name()
				if p != "." {
					child = p + "/" + child
				}
				queue = append(queue, child)
			}
		}
	}
	return nil
}

// ExportChanges reads a separate edited copy, with native filesystem errors
// distinguished from absence. This is not container-archive absence authority.
func (s *Snapshot) ExportChanges(plan *ChangePlan, modified string) ([]byte, error) {
	return s.ExportChangesContext(context.Background(), plan, modified)
}

// ExportChangesContext checks cancellation between bounded native operations.
// The owner copy must be quiescent; sequential reads are not an atomic snapshot.
func (s *Snapshot) ExportChangesContext(ctx context.Context, plan *ChangePlan, modified string) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if !s.boundChanges(plan) {
		return nil, Err
	}
	root, e := os.OpenRoot(modified)
	if e != nil {
		return nil, Err
	}
	defer root.Close()
	if e := checkChangeTree(ctx, root, plan); e != nil {
		return nil, e
	}
	edits := map[string][]byte{}
	for _, p := range plan.paths {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		b, present, e := changeCandidate(root, p)
		if e != nil {
			return nil, Err
		}
		if present {
			edits[p] = b
		}
	}
	patch, e := s.PatchChanges(plan, edits)
	if e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return patch, nil
}
