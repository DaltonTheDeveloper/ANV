package vault

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/DaltonTheDeveloper/ANV/internal/dotenv"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

const maxOriginals = 16
const maxOriginalBytes = 1 << 20

type archivedOriginal struct {
	Relative string `json:"relative"`
	Identity string `json:"identity"`
	Raw      []byte `json:"raw"`
}

func (a *originalArchive) clear() {
	if a == nil {
		return
	}
	clear(a.Raw)
	for i := range a.Originals {
		clear(a.Originals[i].Raw)
	}
}

func (a *originalArchive) originals() []archivedOriginal {
	if a.Version == 1 {
		return []archivedOriginal{{a.OriginalRelative, a.OriginalIdentity, a.Raw}}
	}
	return a.Originals
}

// values authenticates the entire explicit input set. No dotenv precedence or
// last-file-wins merge is inferred, even when duplicate values happen to agree.
func (a *originalArchive) values() (map[string]string, error) {
	if a == nil || a.SourceOS == "" || a.SourceRoot == "" || a.SourceIdentity == "" || !utf8.ValidString(a.SourceOS) || !utf8.ValidString(a.SourceRoot) || !utf8.ValidString(a.SourceIdentity) {
		return nil, Err
	}
	switch a.Version {
	case 1:
		if a.Originals != nil {
			return nil, Err
		}
	case 2:
		if a.OriginalRelative != "" || a.OriginalIdentity != "" || a.Raw != nil || len(a.Originals) < 2 || len(a.Originals) > maxOriginals {
			return nil, Err
		}
	default:
		return nil, Err
	}
	values := map[string]string{}
	seenKeys := map[string]bool{}
	originals := a.originals()
	total := 0
	for i, original := range originals {
		if !securefs.RelativeName(original.Relative) || !utf8.ValidString(original.Relative) || original.Identity == "" || !utf8.ValidString(original.Identity) || len(original.Raw) > maxOriginalBytes-total {
			return nil, Err
		}
		total += len(original.Raw)
		if i > 0 && originals[i-1].Relative >= original.Relative {
			return nil, Err
		}
		for _, prior := range originals[:i] {
			if prior.Identity == original.Identity || a.SourceOS == "windows" && strings.EqualFold(prior.Relative, original.Relative) {
				return nil, Err
			}
		}
		parsed, err := dotenv.Parse(bytes.NewReader(original.Raw))
		if err != nil {
			return nil, Err
		}
		for name, value := range parsed {
			folded := strings.ToUpper(name)
			if seenKeys[folded] {
				return nil, Err
			}
			seenKeys[folded] = true
			values[name] = value
		}
	}
	if dotenv.Validate(values) != nil {
		return nil, Err
	}
	return values, nil
}

// Preflight the same private bounds used by the authenticated reader before
// creating a destination. The reserved envelope room exceeds AES-GCM framing.
func archiveBounded(a *originalArchive) bool {
	b, err := json.Marshal(a)
	defer clear(b)
	return err == nil && len(b) <= (2<<20)-1024
}
