//go:build linux

package guard

// The complete finite normal path is integrated here first. It is not public
// admission or interactive/PTY/cancellation-cleanup qualification. Unknown
// outcomes retain their exact journal; there is no administrator fallback.
import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

type podmanBatchWorkResult struct {
	files       map[string][]byte
	out, stderr []byte
	code        int
	transaction string
}

func newWorkPodman(ctx context.Context, api *podmanAPI, image, transaction, state string) (*journaledPodman, error) {
	g, e := newJournaledPodman(ctx, api, image, transaction, state)
	if e != nil {
		return nil, e
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current(ctx) != nil || g.j.append("provider-work-begin", "", nil) != nil || g.current(ctx) != nil {
		g.fail()
		return nil, Err
	}
	return g, nil
}

func (g *journaledPodman) collectWorkCandidates(ctx context.Context, candidates []string) (map[string][]byte, error) {
	if g == nil {
		return nil, Err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.current(ctx) != nil || !g.j.state.work || g.j.state.phase != "paused" || g.j.state.pending != "" || g.native(ctx, true) != nil {
		return nil, g.fail()
	}
	result := make(map[string][]byte)
	total := 0
	for _, name := range candidates {
		data, present, e := readChangeCandidate(ctx, g.session.data, name)
		if e != nil {
			return nil, g.fail()
		}
		if present {
			total += len(data)
			if total > 16*workFileLimit {
				return nil, g.fail()
			}
			result[name] = data
		}
	}
	if g.native(ctx, true) != nil || g.current(ctx) != nil {
		return nil, g.fail()
	}
	return result, nil
}

func workPodmanBatch(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string, input []byte) (result podmanBatchWorkResult, err error) {
	return workPodmanSession(ctx, profile, state, image, files, candidates, argv, input, nil)
}

func workPodmanTTY(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string, in io.Reader, out io.Writer) (result podmanBatchWorkResult, err error) {
	if !nativeChangesSupported() || ctx.Err() != nil {
		return result, Err
	}
	terminal, e := preparePodmanTerminal(in, out)
	if e != nil {
		return result, e
	}
	defer func() {
		if terminal.finish() != nil {
			result = podmanBatchWorkResult{transaction: result.transaction}
			err = workRefused("Podman owner terminal restoration/closure")
		}
	}()
	if _, e := terminal.size(); e != nil {
		return result, e
	}
	return workPodmanSession(ctx, profile, state, image, files, candidates, argv, nil, terminal)
}

func workPodmanSession(ctx context.Context, profile, state, image string, files map[string][]byte, candidates, argv []string, input []byte, terminal *podmanTerminal) (result podmanBatchWorkResult, err error) {
	if !nativeChangesSupported() || profile == "" || state == "" || !imageID.MatchString(image) || ctx.Err() != nil || !validExecInput(argv, input) {
		return result, Err
	}
	plan, e := planPodmanWork(files, candidates, argv, terminal != nil)
	if e != nil {
		return result, e
	}
	// No profile or journal is opened until exact seed framing, input and the
	// complete operation/cleanup budget have been accepted above.
	api, e := newPodmanAPI(ctx, profile)
	if e != nil {
		return result, e
	}
	defer func() {
		if api.provision.root.Close() != nil {
			err = workRefused("Podman Work API handle closure")
		}
		if err != nil {
			result = podmanBatchWorkResult{transaction: result.transaction}
		}
	}()
	token := make([]byte, 16)
	if _, e := rand.Read(token); e != nil {
		return result, Err
	}
	result.transaction = hex.EncodeToString(token)
	g, e := newWorkPodman(ctx, api, image, result.transaction, state)
	if e != nil {
		return result, e
	}
	defer g.close()
	if e := g.create(ctx); e != nil {
		return result, fmt.Errorf("Podman Work create: %w", e)
	}
	for _, step := range []struct {
		op    podmanOp
		stage string
	}{{podmanContainerStart, "initial start/custody"}, {podmanContainerPause, "initial pause"}, {podmanContainerUnpause, "initial unpause"}} {
		if e := g.transition(ctx, step.op); e != nil {
			return result, fmt.Errorf("Podman Work %s: %w", step.stage, e)
		}
	}
	for _, seed := range plan.seeds {
		r, e := g.execFinite(ctx, podmanWorkSeedArgv(), seed)
		if e != nil || !r.terminal || r.code != 0 || len(r.out) != 0 || len(r.stderr) != 0 {
			return result, workRefused("Podman Work fixed seed execution")
		}
	}
	if g.transition(ctx, podmanContainerPause) != nil {
		return result, workRefused("Podman Work seeded pause")
	}
	seeded, e := g.collectWorkCandidates(ctx, plan.candidates)
	if e != nil || len(seeded) != len(plan.files) {
		return result, workRefused("Podman Work seeded candidate verification")
	}
	for name, expected := range plan.files {
		actual, exists := seeded[name]
		if !exists || !bytes.Equal(actual, expected) {
			return result, workRefused("Podman Work original seeded bytes")
		}
	}
	if g.transition(ctx, podmanContainerUnpause) != nil {
		return result, workRefused("Podman Work seeded unpause")
	}
	var agent podmanExecResult
	var rejectedCleanup podmanSealedCleanup
	if terminal == nil {
		agent, rejectedCleanup, e = g.execFiniteAgent(ctx, plan.argv, input)
	} else {
		agent, rejectedCleanup, e = g.execTTY(ctx, plan.argv, terminal)
	}
	if rejectedCleanup != nil {
		// Own/close the handoff before any generic error return. This path
		// never reads candidates or publishes buffered guest output. Live TTY
		// bytes were already streamed and cannot be recalled.
		return result, finishRejectedPodmanCleanup(rejectedCleanup, e)
	}
	if e != nil || !agent.terminal || agent.code < 0 || agent.code >= 125 {
		return result, podmanStageFailure(Err, "Podman Work agent outcome unresolved", e)
	}
	if g.transition(ctx, podmanContainerPause) != nil {
		return result, workRefused("Podman Work final pause")
	}
	edited, e := g.collectWorkCandidates(ctx, plan.candidates)
	if e != nil {
		return result, workRefused("Podman Work frozen candidate collection")
	}
	cleanup, e := g.sealWorkCleanup(ctx)
	if e != nil {
		return result, e
	}
	// The healthy original owner has joined its finite IO and closed every data
	// reference. Cleanup is independent of subsequent cancellation, but a
	// cancelled caller still receives no files/result after cleanup.
	clean, stop := context.WithTimeout(context.Background(), 25*time.Second)
	e = cleanup.remove(clean)
	stop()
	closed := cleanup.close()
	if e != nil {
		return result, fmt.Errorf("Podman Work exact cleanup: %w", e)
	}
	if closed != nil || ctx.Err() != nil {
		return result, workRefused("Podman Work handle closure or original cancellation")
	}
	result.files, result.code = edited, agent.code
	result.out, result.stderr = agent.out, agent.stderr
	return result, nil
}

func finishRejectedPodmanCleanup(cleanup podmanSealedCleanup, policyErr error) error {
	var rejected *podmanRejectedTerminal
	if errors.Is(policyErr, errPodmanMutationUnknown) || errors.Is(policyErr, context.Canceled) || errors.Is(policyErr, context.DeadlineExceeded) || !errors.As(policyErr, &rejected) || rejected == nil || !regexpContainerID(rejected.id) || rejected.code < 125 || rejected.code > 255 {
		_ = cleanup.close()
		return workRefused("Podman rejected-result cleanup handoff policy")
	}
	clean, stop := context.WithTimeout(context.Background(), 25*time.Second)
	err := cleanup.remove(clean)
	stop()
	closed := cleanup.close()
	if err != nil {
		return fmt.Errorf("Podman Work exact cleanup: %w", err)
	}
	if closed != nil {
		return workRefused("Podman rejected-result handle closure")
	}
	// The caller's API/root closer can still replace this error before it
	// reaches the owner adapter. Only the surviving marker renders completion.
	return &podmanResultCleanupCompleted{}
}
