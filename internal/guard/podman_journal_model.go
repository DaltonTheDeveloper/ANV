package guard

// Internal metadata protocol only. A valid record is not a provider receipt or
// workspace admission. No V1 record, endpoint, argv, source or auth is consumed.
import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

const v2JournalDomain = "ANV-PODMAN-WORKSPACE-JOURNAL-2"
const v2JournalPolicy = "native-rootful-linux-offline-1"
const v2RecordLimit = 4096
const v2NativeRecordLimit = retirementLimit + 4096
const v2RecordCount = 128

func v2RecordBound(kind string) int {
	if kind == "start-ack-native" {
		return v2NativeRecordLimit
	}
	return v2RecordLimit
}

func v2BudgetAllows(sequence int, kind string) bool {
	if sequence < 0 || sequence >= v2RecordCount {
		return false
	}
	if v2RecoveryEvent(kind) {
		return true
	}
	cost := 1
	if strings.HasSuffix(kind, "-begin") {
		cost = 2
	} // begin plus its ACK
	if kind == "provider-gates-begin" {
		cost = 1 // protocol marker has no matching ACK
	}
	if kind == "exec-create-begin" {
		cost = 4 // create begin/ACK, start begin/terminal ACK
	}
	return sequence+cost+5 <= v2RecordCount // exact teardown/absence/done slots
}

type v2Binding struct {
	Domain      string `json:"domain"`
	Version     int    `json:"version"`
	Backend     string `json:"backend"`
	Policy      string `json:"policy"`
	Service     string `json:"service_sha256"`
	Boot        string `json:"boot_epoch_sha256"`
	ProfileRoot string `json:"profile_root_identity"`
	Graph       string `json:"graph_identity"`
	Image       string `json:"image"`
	Transaction string `json:"transaction"`
}

func nativeJournalID(s string) bool {
	p := strings.Split(s, ":")
	if len(p) != 3 || p[0] != "unix" {
		if len(p) != 4 || p[0] != "windows" {
			return false
		}
	}
	for _, part := range p[1:] {
		n, e := strconv.ParseUint(part, 10, 64)
		if e != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return len(s) < 128
}
func (b v2Binding) valid() bool {
	return b.Domain == v2JournalDomain && b.Version == 2 && b.Backend == "podman" && b.Policy == v2JournalPolicy && regexpContainerID(b.Service) && regexpContainerID(b.Boot) && strings.HasPrefix(b.ProfileRoot, "unix:") && nativeJournalID(b.ProfileRoot) && strings.HasPrefix(b.Graph, "unix:") && nativeJournalID(b.Graph) && imageID.MatchString(b.Image) && podmanTransaction("org.anv.run", b.Transaction)
}

type v2Intent struct {
	Binding v2Binding `json:"binding"`
	Root    string    `json:"runtime_root_identity"`
	Marker  string    `json:"runtime_marker_identity"`
	Lease   string    `json:"lease_identity"`
}
type v2Record struct {
	Domain       string                `json:"domain"`
	Sequence     int                   `json:"sequence"`
	File         string                `json:"file_identity"`
	PreviousFile string                `json:"previous_file_identity"`
	PreviousSHA  string                `json:"previous_sha256"`
	Kind         string                `json:"kind"`
	Intent       *v2Intent             `json:"intent"`
	CID          string                `json:"container_id"`
	Parent       *volumeParentIdentity `json:"parent_custody"`
	// Omission preserves the exact legacy encoding; explicit null is rejected by
	// canonical roundtrip. Only start-ack-native can carry this extension.
	Retirement *retirementLocator `json:"retirement,omitempty"`
	// Only the new provider protocol's exec-create-ack may carry an execution
	// receipt. Omission preserves all historical canonical record bytes.
	Execution string `json:"execution_id,omitempty"`
}

func parseV2Record(raw []byte, file string, sequence int, previousFile, previousSHA string) (v2Record, error) {
	var r v2Record
	if len(raw) == 0 || len(raw) > v2NativeRecordLimit || sequence < 0 || sequence >= v2RecordCount || !nativeJournalID(file) {
		return r, Err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || len(raw) > v2RecordBound(r.Kind) {
		return v2Record{}, Err
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canonical) || r.Domain != v2JournalDomain || r.Sequence != sequence || r.File != file || r.PreviousFile != previousFile || r.PreviousSHA != previousSHA {
		return v2Record{}, Err
	}
	if !v2BudgetAllows(sequence, r.Kind) {
		return v2Record{}, Err
	}
	if sequence == 0 {
		if previousFile != "" || previousSHA != "" || r.Kind != "intent" || r.Intent == nil {
			return v2Record{}, Err
		}
	} else if !nativeJournalID(previousFile) || !regexpContainerID(previousSHA) || r.Intent != nil {
		return v2Record{}, Err
	}
	return r, nil
}

func validV2Parent(p *volumeParentIdentity, b v2Binding) bool {
	if p == nil || !p.Root.approved(false) || !p.Graph.approved(false) || !p.Volumes.approved(false) || !p.Parent.approved(true) {
		return false
	}
	id := func(i nativeDirIdentity) string {
		return "unix:" + strconv.FormatUint(i.Device, 10) + ":" + strconv.FormatUint(i.Inode, 10)
	}
	return id(p.Root) == b.ProfileRoot && id(p.Graph) == b.Graph
}

type v2JournalState struct {
	phase, pending                               string
	cid, candidate                               string
	execution                                    string
	executions                                   []string
	parent                                       *volumeParentIdentity
	retirement                                   *retirementLocator
	closing, containerAbsent, volumeAbsent, done bool
	provider                                     bool
}

// The model records ordering, not actual daemon facts. Only a future reviewed
// caller may emit ACK/absence after verifying the corresponding native/API fact.
func applyV2Record(s v2JournalState, r v2Record, b v2Binding) (v2JournalState, error) {
	if s.done || s.candidate != "" {
		return s, Err
	}
	if r.Kind != "intent" && r.Intent != nil {
		return s, Err
	}
	if r.Kind != "container-ack" && r.Kind != "container-candidate" && r.CID != "" {
		return s, Err
	}
	if r.Kind != "start-ack" && r.Kind != "start-ack-native" && r.Parent != nil {
		return s, Err
	}
	if r.Kind != "start-ack-native" && r.Retirement != nil {
		return s, Err
	}
	if r.Kind != "exec-create-ack" && r.Execution != "" {
		return s, Err
	}
	// Provider protocol metadata is not an action barrier. No deletion or
	// completion event in this protocol is admitted before separate native
	// late-action/quiescence qualification. Historical metadata stays unchanged.
	if s.provider && v2RecoveryEvent(r.Kind) {
		return s, Err
	}
	switch r.Kind {
	case "intent":
		if s.phase != "" || r.Intent == nil || r.Intent.Binding != b || !b.valid() || !nativeJournalID(r.Intent.Root) || !nativeJournalID(r.Intent.Marker) || !nativeJournalID(r.Intent.Lease) {
			return s, Err
		}
		s.phase = "intent"
	case "provider-gates-begin":
		if s.phase != "intent" || s.provider || r.Sequence != 1 {
			return s, Err
		}
		s.provider = true
	case "volume-start":
		if s.phase != "intent" {
			return s, Err
		}
		s.phase = "volume-start"
	case "volume-ack":
		if s.phase != "volume-start" {
			return s, Err
		}
		s.phase = "volume-ack"
	case "container-start":
		if s.phase != "volume-ack" {
			return s, Err
		}
		s.phase = "container-start"
	case "container-candidate":
		if s.phase != "container-start" || !regexpContainerID(r.CID) {
			return s, Err
		}
		s.candidate = r.CID
	case "container-ack":
		if s.phase != "container-start" || !regexpContainerID(r.CID) {
			return s, Err
		}
		s.cid = r.CID
		s.phase = "container-ack"
	case "start-begin":
		if s.phase != "container-ack" {
			return s, Err
		}
		s.phase = "starting"
		s.pending = "start"
	case "start-ack", "start-ack-native":
		if s.phase != "starting" || s.pending != "start" || !validV2Parent(r.Parent, b) {
			return s, Err
		}
		if s.provider && r.Kind != "start-ack-native" {
			return s, Err
		}
		if r.Kind == "start-ack-native" {
			locator, e := v2RetirementCopy(r.Retirement, b, s.cid)
			if e != nil || s.candidate != "" || s.closing {
				return s, Err
			}
			s.retirement = locator
		}
		copy := *r.Parent
		s.parent = &copy
		s.phase = "running"
		s.pending = ""
	case "exec-begin", "pause-begin":
		if s.phase != "running" || s.pending != "" || s.closing {
			return s, Err
		}
		if s.provider && r.Kind == "exec-begin" {
			return s, Err
		}
		s.pending = strings.TrimSuffix(r.Kind, "-begin")
	case "exec-ack":
		if s.provider || s.phase != "running" || s.pending != "exec" {
			return s, Err
		}
		s.pending = ""
	case "exec-create-begin":
		if !s.provider || s.phase != "running" || s.pending != "" || s.execution != "" || s.closing || s.retirement == nil {
			return s, Err
		}
		s.pending = "exec-create"
	case "exec-create-ack":
		if !s.provider || s.phase != "running" || s.pending != "exec-create" || s.execution != "" || !regexpContainerID(r.Execution) {
			return s, Err
		}
		for _, id := range s.executions {
			if id == r.Execution {
				return s, Err
			}
		}
		s.executions = append(append([]string(nil), s.executions...), r.Execution)
		s.execution = r.Execution
		s.pending = "exec-created"
	case "exec-start-begin":
		if !s.provider || s.phase != "running" || s.pending != "exec-created" || !regexpContainerID(s.execution) {
			return s, Err
		}
		s.pending = "exec-start"
	case "exec-terminal-ack":
		if !s.provider || s.phase != "running" || s.pending != "exec-start" || !regexpContainerID(s.execution) {
			return s, Err
		}
		s.pending = ""
		s.execution = ""
	case "pause-ack":
		if s.phase != "running" || s.pending != "pause" {
			return s, Err
		}
		s.phase = "paused"
		s.pending = ""
	case "unpause-begin":
		if s.phase != "paused" || s.pending != "" {
			return s, Err
		}
		s.pending = "unpause"
	case "unpause-ack":
		if s.phase != "paused" || s.pending != "unpause" {
			return s, Err
		}
		s.phase = "running"
		s.pending = ""
	case "container-remove-begin":
		if s.closing || s.parent == nil || !regexpContainerID(s.cid) || (s.phase != "running" && s.phase != "paused") {
			return s, Err
		}
		s.closing = true
		s.phase = "closing"
		s.pending = "container-remove"
	case "container-absent":
		if !s.closing || s.pending != "container-remove" {
			return s, Err
		}
		s.containerAbsent = true
		s.pending = ""
	case "volume-remove-begin":
		if !s.containerAbsent || s.volumeAbsent || s.pending != "" {
			return s, Err
		}
		s.pending = "volume-remove"
	case "volume-absent":
		if !s.containerAbsent || s.pending != "volume-remove" {
			return s, Err
		}
		s.volumeAbsent = true
		s.pending = ""
	case "done":
		if !s.containerAbsent || !s.volumeAbsent || s.pending != "" {
			return s, Err
		}
		s.done = true
	default:
		return s, Err
	}
	return s, nil
}

// A copy is a recorded metadata claim, never capture provenance or provider
// authority. Enforce the independent locator limit as well as its envelope bound.
func v2RetirementCopy(l *retirementLocator, binding v2Binding, cid string) (*retirementLocator, error) {
	if l == nil {
		return nil, Err
	}
	copy := *l
	copy.Nodes = append([]retirementNode(nil), l.Nodes...)
	if copy.Binding != binding || copy.CID != cid || !regexpContainerID(cid) {
		return nil, Err
	}
	raw, e := json.Marshal(copy)
	if e != nil {
		return nil, Err
	}
	parsed, e := parseRetirementLocator(raw)
	if e != nil {
		return nil, Err
	}
	return &parsed, nil
}

func v2RecoveryEvent(kind string) bool {
	return kind == "container-remove-begin" || kind == "container-absent" || kind == "volume-remove-begin" || kind == "volume-absent" || kind == "done"
}
