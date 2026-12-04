package guard

// Integrated Podman Work is under implementation. These helpers are not public
// admission; the complete owner/stream/cleanup/recovery path must be qualified
// before a CLI can submit source through it. Docker and Trusted are unchanged.
import (
	"bytes"
	"encoding/base64"
	"sort"
)

const podmanWorkSeedLimit = 64 << 20
const podmanWorkResizeLimit = 16
const podmanWorkCleanupRecords = 8

// Fixed seed execs use the existing owned finite transport. Actual TAR/base64
// chunks each fit its buffered input contract. The base64 transport cannot
// accidentally submit the service's detach-key byte sequence.
// The helpers are part of the separately reviewed immutable tool image.
const podmanWorkSeedScript = "umask 077; /usr/bin/base64 --decode | /bin/tar --no-same-owner --no-same-permissions --delay-directory-restore -xf - -C /work"

func podmanWorkSeedArgv() []string {
	return []string{"/bin/sh", "-c", podmanWorkSeedScript}
}

type podmanWorkPlan struct {
	seeds      [][]byte
	files      map[string][]byte
	argv       []string
	candidates []string
	pty        bool
	resizeMax  int
	records    int
}

// Precompute the actual complete TAR framing and encoded bound before any
// profile, journal, service or resource is opened. There is no vault/key/auth
// parameter. Source selection remains the owner's responsibility.
func planPodmanWork(files map[string][]byte, candidates, argv []string, pty bool) (podmanWorkPlan, error) {
	if !validChangeCandidates(files, candidates) || !validExecInput(argv, nil) {
		return podmanWorkPlan{}, Err
	}
	owned := make(map[string][]byte, len(files))
	names := make([]string, 0, len(files))
	for name, data := range files {
		owned[name] = bytes.Clone(data)
		names = append(names, name)
	}
	sort.Strings(names)
	var seeds [][]byte
	encodedTotal := 0
	var split func([]string) error
	split = func(names []string) error {
		chunk := make(map[string][]byte, len(names))
		for _, name := range names {
			chunk[name] = owned[name]
		}
		payload, e := workArchive(chunk)
		if e != nil || len(payload) > podmanWorkSeedLimit/4*3 {
			return Err
		}
		size := base64.StdEncoding.EncodedLen(len(payload))
		if size > execCaptureLimit {
			if len(names) < 2 {
				return Err
			}
			if e := split(names[:len(names)/2]); e != nil {
				return e
			}
			return split(names[len(names)/2:])
		}
		if size > podmanWorkSeedLimit-encodedTotal {
			return Err
		}
		encoded := make([]byte, size)
		base64.StdEncoding.Encode(encoded, payload)
		encodedTotal += size
		seeds = append(seeds, encoded)
		return nil
	}
	if split(names) != nil || len(seeds) == 0 {
		return podmanWorkPlan{}, workRefused("Podman reviewed seed encoding bound")
	}
	// Intent/provider/work markers3; volume/container/start6; initial pause and
	// unpause4; seed exec4; seed freeze/recheck/unpause4; agent exec4; final
	// pause2; seal/container begin+ACK+absence/volume begin+ACK+absence/done8.
	records := 3 + 6 + 4 + 4*len(seeds) + 4 + 4 + 2 + podmanWorkCleanupRecords
	resizes := 0
	if pty {
		resizes = podmanWorkResizeLimit
		records += resizes * 2 // every actual dispatched resize has begin/ACK
	}
	if records > v2RecordCount {
		return podmanWorkPlan{}, workRefused("Podman complete work journal capacity")
	}
	return podmanWorkPlan{seeds: seeds, files: owned, argv: append([]string(nil), argv...),
		candidates: append([]string(nil), candidates...), pty: pty, resizeMax: resizes, records: records}, nil
}
