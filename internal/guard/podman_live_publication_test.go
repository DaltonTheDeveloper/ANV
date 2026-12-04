package guard

// Association/structure controls only. Synthetic handles cannot pass the real
// binding/held guard and do not attest native execution or provider provenance.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

type liveTestLifetime struct {
	id     int
	closed bool
}

func (f *liveTestLifetime) current(kernelIdentity) error { return Err }
func (f *liveTestLifetime) close()                       { f.closed = true }

type liveTestParent struct {
	value  volumeParentIdentity
	closed bool
}

func (p *liveTestParent) identity() volumeParentIdentity           { return p.value }
func (p *liveTestParent) current(*podmanServiceRoot, string) error { return Err }
func (p *liveTestParent) close()                                   { p.closed = true }

func livePublicationMetadata(t *testing.T) *journaledPodman {
	t.Helper()
	_, j := v2ProviderMetadata(t)
	b := j.intent.Binding
	dir := filepath.Join(t.TempDir(), "synthetic-not-a-provision")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("synthetic provision geometry")
	}
	a := &podmanAPI{identity: b.Service, provision: &podmanServiceRoot{path: dir}}
	w, e := newPodmanLifecycle(a, b.Image, b.Transaction)
	if e != nil {
		t.Fatal("metadata lifecycle")
	}
	w.journaled = true
	w.cid = j.state.cid
	w.volumeAttempted, w.volumeAcknowledged, w.containerAttempted, w.containerAcknowledged = true, true, true, true
	data, e := os.CreateTemp(t.TempDir(), "synthetic-data-")
	if e != nil {
		t.Fatal(e)
	}
	parent := &liveTestParent{value: *j.state.parent}
	lifetime := &liveTestLifetime{id: 1}
	locator, e := j.recordedRetirement()
	if e != nil {
		t.Fatal(e)
	}
	s := &kernelSession{api: a, service: b.Service, id: w.cid, workspace: kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: w.transaction}, identity: locator.Init, data: data, lifetime: lifetime, parent: parent}
	ctx, cancel := context.WithCancel(context.Background())
	g := &journaledPodman{lifetime: ctx, cancel: cancel, w: w, j: j, binding: b, session: s}
	g.live = &podmanLivePublication{journal: j, api: a, session: s, data: data, lifetime: lifetime, parent: parent, identity: parent.value, locator: locator}
	g.owned = g.live
	t.Cleanup(func() { g.close(); s.close(); data.Close() })
	if !g.liveMatches() {
		t.Fatal("pure synthetic association")
	}
	return g
}

func TestPodmanLivePublicationOriginalHandleClosure(t *testing.T) {
	for _, substitute := range []string{"data", "lifetime", "parent", "session", "journal", "seal"} {
		t.Run(substitute, func(t *testing.T) {
			g := livePublicationMetadata(t)
			original := g.owned
			var probe [1]byte
			if n, e := original.data.Read(probe[:]); n != 0 || !errors.Is(e, io.EOF) {
				t.Fatal("original empty-file read positive control", n, e)
			}
			foreign, e := os.CreateTemp(t.TempDir(), "foreign-owned-")
			if e != nil {
				t.Fatal(e)
			}
			defer foreign.Close()
			lifetime := &liveTestLifetime{id: 2}
			parent := &liveTestParent{value: original.identity}
			switch substitute {
			case "data":
				g.session.data = foreign
			case "lifetime":
				g.session.lifetime = lifetime
			case "parent":
				g.session.parent = parent
			case "session":
				g.session = &kernelSession{data: foreign, lifetime: lifetime, parent: parent}
			case "journal":
				g.j = &v2Journal{}
			case "seal":
				g.live = nil
			}
			if g.publishLive(context.Background(), "exec-create-begin", "") == nil || !g.failed || g.live != nil || !original.closed || !original.session.closed || !original.journal.closed || !original.lifetime.(*liveTestLifetime).closed || !original.parent.(*liveTestParent).closed {
				t.Fatal("original ownership not closed after local refusal")
			}
			// Windows Stat uses statHandle directly and need not map the OS
			// invalid-handle error to os.ErrClosed. File.Read uses the portable
			// poll/closed-file path; a failed metadata read alone is not proof.
			n, readError := original.data.Read(probe[:])
			_, statError := original.data.Stat()
			t.Logf("synthetic-owned-file closed_read=%t stat_closed=%t stat_error=%v", errors.Is(readError, os.ErrClosed), errors.Is(statError, os.ErrClosed), statError)
			if n != 0 || !errors.Is(readError, os.ErrClosed) {
				t.Fatal("original data handle leaked", n, readError)
			}
			g.fail()
			g.close()
			g.close()
			if _, e := foreign.Stat(); e != nil || lifetime.closed || parent.closed || g.session != original.session || g.j != original.journal {
				t.Fatal("repeat fail/close touched foreign capabilities")
			}
		})
	}
}

func TestPodmanLivePublicationOriginalAssociation(t *testing.T) {
	cases := map[string]func(*journaledPodman){
		"missing-seal":             func(g *journaledPodman) { g.live = nil },
		"foreign-journal":          func(g *journaledPodman) { copy := *g.j; g.j = &copy },
		"reacquired-session":       func(g *journaledPodman) { copy := *g.session; g.session = &copy },
		"foreign-api":              func(g *journaledPodman) { copy := *g.w.api; g.w.api = &copy },
		"data-nil":                 func(g *journaledPodman) { g.session.data = nil },
		"reacquired-lifetime":      func(g *journaledPodman) { g.session.lifetime = &liveTestLifetime{id: 1} },
		"reacquired-parent":        func(g *journaledPodman) { g.session.parent = &liveTestParent{value: g.live.identity} },
		"closed-session":           func(g *journaledPodman) { g.session.closed = true },
		"foreign-service":          func(g *journaledPodman) { g.session.service = strings.Repeat("f", 64) },
		"foreign-cid":              func(g *journaledPodman) { g.session.id = strings.Repeat("f", 64) },
		"foreign-init":             func(g *journaledPodman) { g.session.identity.PID++ },
		"foreign-workspace":        func(g *journaledPodman) { g.session.workspace.Transaction = strings.Repeat("f", 32) },
		"changed-parent":           func(g *journaledPodman) { g.session.parent.(*liveTestParent).value.Parent.Inode++ },
		"changed-locator":          func(g *journaledPodman) { g.live.locator.Nodes[0].Identity.Inode++ },
		"changed-recorded-locator": func(g *journaledPodman) { g.j.state.retirement.MountID++ },
		"changed-recorded-parent":  func(g *journaledPodman) { g.j.state.parent.Parent.Inode++ },
		"missing-native-record":    func(g *journaledPodman) { g.j.state.retirement = nil },
		"missing-parent-record":    func(g *journaledPodman) { g.j.state.parent = nil },
		"legacy-mode":              func(g *journaledPodman) { g.w.journaled = false },
		"legacy-metadata":          func(g *journaledPodman) { g.j.state.provider = false },
		"recovered":                func(g *journaledPodman) { g.j.recovered = true },
		"poisoned":                 func(g *journaledPodman) { g.j.poisoned = true },
		"blocked":                  func(g *journaledPodman) { g.j.blocked = true },
		"work-sealed":              func(g *journaledPodman) { g.j.state.sealed = true },
		"closed-writer":            func(g *journaledPodman) { g.j.close() },
		"wrong-binding":            func(g *journaledPodman) { g.binding.Boot = strings.Repeat("f", 64) },
		"wrong-transaction":        func(g *journaledPodman) { g.w.transaction = strings.Repeat("f", 32) },
		"wrong-image":              func(g *journaledPodman) { g.w.image = strings.Repeat("f", 64) },
		"wrong-name":               func(g *journaledPodman) { g.w.name = "anv-" + strings.Repeat("f", 32) },
		"wrong-volume":             func(g *journaledPodman) { g.w.volume = "anv-work-" + strings.Repeat("f", 32) },
		"wrong-mount":              func(g *journaledPodman) { g.w.mountpoint = path.Join(g.w.api.provision.path, "foreign") },
		"candidate":                func(g *journaledPodman) { g.j.state.candidate = strings.Repeat("f", 64) },
		"closing":                  func(g *journaledPodman) { g.j.state.closing = true },
		"done":                     func(g *journaledPodman) { g.j.state.done = true },
		"container-absent":         func(g *journaledPodman) { g.j.state.containerAbsent = true },
		"volume-absent":            func(g *journaledPodman) { g.j.state.volumeAbsent = true },
		"lost-receipt":             func(g *journaledPodman) { g.w.containerAcknowledged = false },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			g := livePublicationMetadata(t)
			mutate(g)
			if g.liveMatches() {
				t.Fatal("substituted metadata/handle association accepted")
			}
			if g.publishLive(context.Background(), "exec-create-begin", "") == nil || !g.failed || g.live != nil || len(g.j.records) != 8 {
				t.Fatal("invalid association advanced local publication")
			}
		})
	}
}

func TestPodmanLivePublicationClosedKindsAndFreshBinding(t *testing.T) {
	wanted := []string{"exec-create-begin", "exec-create-ack", "exec-start-begin", "exec-terminal-ack", "pause-begin", "pause-ack", "unpause-begin", "unpause-ack"}
	for _, kind := range wanted {
		if !livePublicationKind(kind) {
			t.Fatal("missing closed live kind")
		}
	}
	for _, kind := range []string{"", "intent", "provider-gates-begin", "volume-start", "volume-ack", "container-start", "container-ack", "start-begin", "start-ack", "start-ack-native", "exec-begin", "exec-ack", "container-remove-begin", "container-absent", "volume-remove-begin", "volume-absent", "done", "export", "exec-start-begin-extra"} {
		t.Run(kind, func(t *testing.T) {
			g := livePublicationMetadata(t)
			if livePublicationKind(kind) || g.publishLive(context.Background(), kind, "") == nil || len(g.j.records) != 8 || g.live != nil {
				t.Fatal("nonlive kind bypassed full path/refusal")
			}
		})
	}
	// Even perfect synthetic metadata/original-pointer association cannot replace
	// the independently selected real native service/provision/held checks.
	for _, mode := range []string{"no-native-service", "canceled", "closed"} {
		t.Run(mode, func(t *testing.T) {
			g := livePublicationMetadata(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			if mode == "closed" {
				g.close()
			}
			if g.publishLive(ctx, "exec-create-begin", "") == nil || len(g.j.records) != 8 || !g.failed || g.live != nil {
				t.Fatal("metadata claim authorized real publication")
			}
		})
	}
	var nilLifetime *liveTestLifetime
	if sameLiveHandle(nilLifetime, nilLifetime) || sameLiveHandle([]int{1}, []int{1}) || sameLiveHandle(&struct{}{}, &struct{}{}) {
		t.Fatal("invalid/zero-size handle identity")
	}
}

func TestPodmanLivePublicationFullBoundaryPreservation(t *testing.T) {
	// Pinned46cf function text and ordered full/native/action calls. Only the
	// local publication method name and the single additional sealed-state
	// refusal are normalized. Native diagnostics have a separately reviewed
	// exact body pin with unchanged ordered predicates. Closed wrappers are checked exactly before
	// following their locked/legacy-false bodies. This is a structural guard,
	// not a substitute for actual phase/custody/fault and request-order tests.
	raw, e := os.ReadFile("podman_provider.go")
	if e != nil {
		t.Fatal(e)
	}
	// Native Windows checkouts may use CRLF; the pinned Git source is LF.
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	fs := token.NewFileSet()
	file, e := parser.ParseFile(fs, "provider.go", raw, 0)
	if e != nil {
		t.Fatal(e)
	}
	expected := map[string]string{"current": "aff0a0fd33996b53935dc98ff5d94a81ae61cd2b7cb46dcfd97dd63e9db28063", "native": "22cfc1788c3f8356d37fd87f431c1c40289ab2fefee38f1847b131cebf8cb765"}
	var calls []string
	wrappers := map[string]string{
		"transition": `{
if g == nil {
return Err
}
g.mu.Lock()
defer g.mu.Unlock()
ctx, done := g.context(ctx)
defer done()
return g.transitionLocked(ctx, op)
}`,
		"execFinite": `{
result, _, err := g.execFiniteMode(ctx, argv, input, false)
return result, err
}`,
		"execFiniteAgent": `{
return g.execFiniteMode(ctx, argv, input, true)
}`,
	}
	formatBody := func(body *ast.BlockStmt) string {
		var b bytes.Buffer
		if format.Node(&b, fs, body) != nil {
			t.Fatal("body format")
		}
		return b.String()
	}
	workOnlyBranches := 0
	wanted := map[string]bool{"g.current": true, "g.native": true, "g.publish": true, "g.publishLive": true, "g.w.prepareCreateStrict": true, "g.w.createVolume": true, "g.w.createContainer": true, "g.w.transitionPrepared": true, "g.w.execFiniteGated": true, "g.w.frozenFileHeld": true, "g.w.captureRetirement": true, "g.w.api.holdKernel": true, "g.j.appendNativeStart": true}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if digest, ok := expected[fn.Name.Name]; ok {
			body := raw[fs.Position(fn.Pos()).Offset:fs.Position(fn.End()).Offset]
			if fn.Name.Name == "current" {
				additionalRefusal := []byte(" || g.j.state.sealed")
				if bytes.Count(body, additionalRefusal) != 1 {
					t.Fatal("exact added sealed-state refusal missing or duplicated")
				}
				body = bytes.Replace(body, additionalRefusal, nil, 1)
			}
			if fmt.Sprintf("%x", sha256.Sum256(body)) != digest {
				t.Fatal("full validation body changed", fn.Name.Name)
			}
			delete(expected, fn.Name.Name)
		}
		if wrapper, ok := wrappers[fn.Name.Name]; ok {
			wantedFile, err := parser.ParseFile(fs, "wrapper.go", "package guard\nfunc expected()"+wrapper, 0)
			if err != nil || formatBody(fn.Body) != formatBody(wantedFile.Decls[0].(*ast.FuncDecl).Body) {
				t.Fatal("closed legacy/Work wrapper changed", fn.Name.Name)
			}
			delete(wrappers, fn.Name.Name)
		}
		projectedName := fn.Name.Name
		if projectedName == "transitionLocked" {
			projectedName = "transition"
		}
		if projectedName == "execFiniteMode" {
			projectedName = "execFinite"
		}
		projected := map[*ast.IfStmt]bool{}
		if fn.Name.Name == "execFiniteMode" {
			// Bind the projection to this exact immutable bool parameter. Only
			// top-level, initializer/else-free branches may be unreachable when
			// the closed legacy wrapper passes false.
			if len(fn.Type.Params.List) != 4 {
				t.Fatal("finite mode signature changed")
			}
			parameter := fn.Type.Params.List[3]
			kind, ok := parameter.Type.(*ast.Ident)
			if !ok || kind.Name != "bool" || len(parameter.Names) != 1 || parameter.Names[0].Name != "cleanupOnRejected" {
				t.Fatal("finite mode flag parameter changed")
			}
			allowedUses := map[*ast.Ident]bool{}
			for _, statement := range fn.Body.List {
				branch, ok := statement.(*ast.IfStmt)
				if !ok {
					continue
				}
				conjunction, ok := branch.Cond.(*ast.BinaryExpr)
				if !ok || conjunction.Op != token.LAND {
					continue
				}
				flag, ok := conjunction.X.(*ast.Ident)
				if !ok || flag.Name != "cleanupOnRejected" {
					continue
				}
				if branch.Init != nil || branch.Else != nil {
					t.Fatal("finite mode projection has reachable initializer/else")
				}
				projected[branch] = true
				allowedUses[flag] = true
			}
			if len(projected) != 2 {
				t.Fatal("finite mode projection branches changed")
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if id, ok := node.(*ast.Ident); ok && id.Name == "cleanupOnRejected" && !allowedUses[id] {
					t.Fatal("finite mode flag reassigned, shadowed or otherwise used")
				}
				return true
			})
		}
		switch fn.Name.Name {
		case "create", "transitionLocked", "execFiniteMode", "frozenFile":
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if branch, ok := node.(*ast.IfStmt); ok && projected[branch] {
					workOnlyBranches++
					return false
				}
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				var b bytes.Buffer
				format.Node(&b, fs, call.Fun)
				if wanted[b.String()] {
					b.Reset()
					format.Node(&b, fs, call)
					calls = append(calls, projectedName+":"+strings.Replace(b.String(), "g.publishLive(", "g.publish(", 1))
				}
				return true
			})
		}
	}
	if len(expected) != 0 {
		t.Fatal("full validation body missing")
	}
	if len(wrappers) != 0 || workOnlyBranches != 2 {
		t.Fatal("closed wrapper or bounded Work-only projection missing")
	}
	encoded, _ := json.Marshal(calls)
	if fmt.Sprintf("%x", sha256.Sum256(encoded)) != "b44b46fb4850b8323788daa6740230b79764232da6850c2322de87fc51d921a9" {
		t.Fatal("ordered full/native/request boundary changed")
	}
}
