package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type diagnosticLifetime struct{ closed, currentCalls int }

func (l *diagnosticLifetime) current(kernelIdentity) error {
	l.currentCalls++
	return errors.New("private lifetime text")
}
func (l *diagnosticLifetime) close() { l.closed++ }

type diagnosticParent struct{ closed, currentCalls int }

func (p *diagnosticParent) identity() volumeParentIdentity { return volumeParentIdentity{} }
func (p *diagnosticParent) current(*podmanServiceRoot, string) error {
	p.currentCalls++
	return errors.New("private parent text")
}
func (p *diagnosticParent) close() { p.closed++ }

func TestNativeSessionClosedStagePreservesRefusalAndClosure(t *testing.T) {
	for _, mode := range []string{"nil", "closed", "handles", "binding", "service-context"} {
		t.Run(mode, func(t *testing.T) {
			file, e := os.Create(filepath.Join(t.TempDir(), "synthetic-public"))
			if e != nil {
				t.Fatal(e)
			}
			defer file.Close()
			life, parent := &diagnosticLifetime{}, &diagnosticParent{}
			s := &kernelSession{api: &podmanAPI{identity: "same"}, service: "same", data: file, lifetime: life, parent: parent}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // current() must refuse before any service/provision access
			want, closes := "native session service current", 1
			switch mode {
			case "nil":
				s = nil
				want = "native session absent or closed"
				closes = 0
			case "closed":
				s.closed = true
				want = "native session absent or closed"
				closes = 0
			case "handles":
				s.api = nil
				want = "native session original handles"
			case "binding":
				s.service = "different"
				want = "native session service binding"
			}
			e = s.held(ctx)
			if !errors.Is(e, Err) || errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) || errors.Is(e, errPodmanMutationUnknown) || strings.Contains(e.Error(), "private") || !strings.HasSuffix(e.Error(), want) {
				t.Fatal("class or closed stage", e)
			}
			if life.closed != closes || parent.closed != closes || life.currentCalls != 0 || parent.currentCalls != 0 {
				t.Fatal("changed close/short circuit", life, parent)
			}
			measurement, e := s.check(ctx, false)
			if !errors.Is(e, Err) || !reflect.DeepEqual(measurement, kernelMeasurement{}) || !strings.Contains(e.Error(), "native session initial custody") || life.closed != closes || parent.closed != closes {
				t.Fatal("closed check acquired result or action", measurement, e)
			}
		})
	}
}

func TestProviderNativeClosedPreflightDoesNotAcquireLowerClasses(t *testing.T) {
	for _, mode := range []string{"absent", "current"} {
		g := &journaledPodman{}
		want := "provider native session absent"
		if mode == "current" {
			g.session = &kernelSession{}
			g.closed = true
			want = "provider native initial current"
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		e := g.native(ctx, false)
		if !errors.Is(e, Err) || errors.Is(e, context.Canceled) || errors.Is(e, errPodmanMutationUnknown) || !strings.HasSuffix(e.Error(), want) {
			t.Fatal("provider error membership changed", e)
		}
		if g.session != nil && g.session.closed {
			t.Fatal("skipped session check performed closure")
		}
	}
}
