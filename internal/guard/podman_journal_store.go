package guard

// Portable private metadata storage. Real Podman binding and provider recovery
// are separate gates. Loading a journal never permits allocation or Work resume.
import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

type v2JournalIO struct {
	open      func(*os.Root, string, int, os.FileMode) (*os.File, error)
	write     func(*os.File, []byte) (int, error)
	sync      func(*os.File) error
	close     func(*os.File) error
	directory func(*os.Root) error
}

func defaultV2IO() v2JournalIO {
	return v2JournalIO{securefs.OpenRootFile, func(f *os.File, b []byte) (int, error) { return f.Write(b) }, func(f *os.File) error { return f.Sync() }, func(f *os.File) error { return f.Close() }, securefs.SyncDirectory}
}

type v2Journal struct {
	base                                 *workJournal
	lease                                *os.File
	intent                               v2Intent
	records                              [][]byte
	state                                v2JournalState
	ops                                  v2JournalIO
	recovered, poisoned, closed, blocked bool
}

func (j *v2Journal) prefix() string { return j.intent.Binding.Transaction + ".podman-v2." }

// V1 already reserves TX.lease exclusively. Sharing only that allocation token
// atomically excludes cross-version same-TX creators; intents stay disjoint.
func (j *v2Journal) leaseName() string       { return j.intent.Binding.Transaction + ".lease" }
func (j *v2Journal) recordName(n int) string { return fmt.Sprintf("%s%03d.json", j.prefix(), n) }
func (j *v2Journal) close() {
	if j == nil || j.closed {
		return
	}
	j.closed = true
	if j.lease != nil {
		j.lease.Close()
	}
	if j.base != nil {
		j.base.close()
	}
}

func v2Read(root *os.Root, name string, limit int64) ([]byte, string, error) {
	f, e := securefs.OpenRootFile(root, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, "", Err
	}
	defer f.Close()
	if !securefs.Private(f, false) {
		return nil, "", Err
	}
	id, e := securefs.Identity(f)
	if e != nil {
		return nil, "", Err
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit || !securefs.Private(f, false) {
		return nil, "", Err
	}
	return b, id, nil
}

// A common lease is an empty reservation/lock object, not a data record. Check
// size/identity on the actual private handle without issuing a competing read
// against the Windows mandatory byte-range lock held by this transaction.
func v2LeaseIdentity(root *os.Root, name string) (string, error) {
	f, e := securefs.OpenRootFile(root, name, os.O_RDONLY, 0)
	if e != nil {
		return "", Err
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || info.Size() != 0 || !securefs.Private(f, false) {
		return "", Err
	}
	id, e := securefs.Identity(f)
	if e != nil {
		return "", Err
	}
	return id, nil
}

// A global bound prevents unbounded traversal of a shared private state root.
// Every same-transaction suffix is interpreted; mixed V1/unknown/holey sets refuse.
func (j *v2Journal) names() ([]string, error) {
	f, e := j.base.root.Open(".")
	if e != nil {
		return nil, Err
	}
	defer f.Close()
	entries, e := f.ReadDir(4097)
	if e != nil && e != io.EOF || len(entries) > 4096 {
		return nil, Err
	}
	names := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(strings.ToLower(name), j.intent.Binding.Transaction+".") {
			continue
		}
		if name == j.leaseName() {
			continue
		}
		if name == j.prefix()+"poison" {
			return nil, Err
		}
		if !strings.HasPrefix(name, j.prefix()) || !strings.HasSuffix(name, ".json") {
			return nil, Err
		}
		n := strings.TrimSuffix(strings.TrimPrefix(name, j.prefix()), ".json")
		i, err := strconv.Atoi(n)
		if err != nil || i < 0 || i >= v2RecordCount || n != fmt.Sprintf("%03d", i) {
			return nil, Err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for n, name := range names {
		if name != j.recordName(n) {
			return nil, Err
		}
	}
	return names, nil
}

func (j *v2Journal) baseCurrent() bool {
	if j == nil || j.closed || j.poisoned || j.base == nil || j.lease == nil || !j.base.current() {
		return false
	}
	marker, id, e := v2Read(j.base.root, ".anv-runtime-state", 64)
	if e != nil || string(marker) != "ANV-RUNTIME-STATE-1" || id != j.intent.Marker || j.base.rootID != j.intent.Root {
		return false
	}
	id, e = v2LeaseIdentity(j.base.root, j.leaseName())
	held, he := securefs.Identity(j.lease)
	info, ie := j.lease.Stat()
	return e == nil && he == nil && ie == nil && info.Size() == 0 && securefs.Private(j.lease, false) && id == held && id == j.intent.Lease
}

func (j *v2Journal) replay() ([][]byte, v2JournalState, error) {
	if !j.baseCurrent() {
		return nil, v2JournalState{}, Err
	}
	names, e := j.names()
	if e != nil {
		return nil, v2JournalState{}, Err
	}
	state := v2JournalState{}
	records := [][]byte{}
	previousFile, previousSHA := "", ""
	for n, name := range names {
		raw, id, e := v2Read(j.base.root, name, v2NativeRecordLimit)
		if e != nil {
			return nil, state, Err
		}
		r, e := parseV2Record(raw, id, n, previousFile, previousSHA)
		if e != nil {
			return nil, state, Err
		}
		if n == 0 && (r.Intent == nil || *r.Intent != j.intent) {
			return nil, state, Err
		}
		state, e = applyV2Record(state, r, j.intent.Binding)
		if e != nil {
			return nil, state, Err
		}
		records = append(records, raw)
		previousFile = id
		previousSHA = serviceDigest(raw)
	}
	if !j.baseCurrent() {
		return nil, state, Err
	}
	return records, state, nil
}

func (j *v2Journal) current() bool {
	records, _, e := j.replay()
	if e != nil || len(records) != len(j.records) {
		return false
	}
	for n, raw := range records {
		if !bytes.Equal(raw, j.records[n]) {
			return false
		}
	}
	return true
}

func (j *v2Journal) poison() {
	if j == nil || j.poisoned {
		return
	}
	j.poisoned = true
	// Best effort only: failing storage cannot promise durable poison. A loaded
	// valid prefix is always cleanup-only and must freshly verify provider facts.
	if j.closed || j.base == nil || !j.base.current() {
		return
	}
	f, e := securefs.OpenRootFile(j.base.root, j.prefix()+"poison", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return
	}
	defer f.Close()
	if securefs.Private(f, false) {
		f.Write([]byte("ANV-PODMAN-V2-POISON-1\n"))
		f.Sync()
	}
	f.Close()
	securefs.SyncDirectory(j.base.root)
}

func (j *v2Journal) append(kind, cid string, parent *volumeParentIdentity) error {
	return j.appendRecord(kind, cid, parent, nil, "")
}

// Internal metadata publication only; callers must independently qualify real
// live capture and mutation ordering. No serialized locator attests its origin.
func (j *v2Journal) appendNativeStart(parent *volumeParentIdentity, locator *retirementLocator) error {
	return j.appendRecord("start-ack-native", "", parent, locator, "")
}

// The receipt is metadata only, never proof that an execution was started or
// completed. A future provider must verify exact ID/CID/config before this ACK.
func (j *v2Journal) appendExecCreated(id string) error {
	return j.appendRecord("exec-create-ack", "", nil, nil, id)
}

func (j *v2Journal) recordedRetirement() (retirementLocator, error) {
	if j == nil || j.closed || j.poisoned {
		return retirementLocator{}, Err
	}
	if !j.current() {
		j.poison()
		return retirementLocator{}, Err
	}
	l, e := v2RetirementCopy(j.state.retirement, j.intent.Binding, j.state.cid)
	if e != nil {
		return retirementLocator{}, Err // legacy parent-only history is ineligible
	}
	return *l, nil
}

func (j *v2Journal) appendRecord(kind, cid string, parent *volumeParentIdentity, locator *retirementLocator, execution string) error {
	if j == nil || j.closed || j.poisoned {
		return Err
	}
	refuse := func() error { j.poison(); return Err }
	if !j.current() {
		return refuse()
	}
	if (j.recovered || j.blocked) && !v2RecoveryEvent(kind) {
		return Err
	}
	if !v2BudgetAllows(len(j.records), kind) {
		if !v2RecoveryEvent(kind) {
			j.blocked = true
			return Err
		}
		return refuse()
	}
	var captured *retirementLocator
	if locator != nil {
		var e error
		captured, e = v2RetirementCopy(locator, j.intent.Binding, j.state.cid)
		if e != nil {
			return refuse()
		}
	}
	var parentCopy *volumeParentIdentity
	if parent != nil {
		copy := *parent
		parentCopy = &copy
	}
	r := v2Record{Domain: v2JournalDomain, Sequence: len(j.records), Kind: kind, CID: cid, Parent: parentCopy, Retirement: captured, Execution: execution}
	if r.Sequence == 0 {
		intent := j.intent
		r.Intent = &intent
	} else {
		var previous v2Record
		if json.Unmarshal(j.records[r.Sequence-1], &previous) != nil {
			return refuse()
		}
		r.PreviousFile = previous.File
		r.PreviousSHA = serviceDigest(j.records[r.Sequence-1])
	}
	_, e := applyV2Record(j.state, r, j.intent.Binding)
	if e != nil {
		return refuse()
	}
	f, e := j.ops.open(j.base.root, j.recordName(r.Sequence), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return refuse()
	}
	defer f.Close()
	r.File, e = securefs.Identity(f)
	if e != nil || !nativeJournalID(r.File) || !securefs.Private(f, false) {
		return refuse()
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > v2RecordBound(kind) {
		return refuse()
	}
	n, e := j.ops.write(f, raw)
	if e != nil || n != len(raw) || !securefs.Private(f, false) || j.ops.sync(f) != nil || j.ops.close(f) != nil || j.ops.directory(j.base.root) != nil {
		return refuse()
	}
	// This new record must agree with the entire held prefix before in-memory
	// state advances. No API/Work authority is produced by this storage helper.
	records, observed, e := j.replay()
	if e != nil || len(records) != len(j.records)+1 || !bytes.Equal(records[len(records)-1], raw) {
		return refuse()
	}
	for i, b := range j.records {
		if !bytes.Equal(b, records[i]) {
			return refuse()
		}
	}
	j.records = records
	j.state = observed
	return nil
}

func createV2Journal(directory string, b v2Binding) (*v2Journal, error) {
	if !b.valid() {
		return nil, Err
	}
	base, e := journalRoot(directory)
	if e != nil {
		return nil, Err
	}
	j := &v2Journal{base: base, intent: v2Intent{Binding: b, Root: base.rootID}, ops: defaultV2IO()}
	keep := false
	defer func() {
		if !keep {
			j.close()
		}
	}()
	_, j.intent.Marker, e = v2Read(base.root, ".anv-runtime-state", 64)
	if e != nil {
		return nil, Err
	}
	names, e := j.names()
	if e != nil || len(names) != 0 {
		return nil, Err
	}
	// names permits a lease while loading; creation must separately refuse it.
	j.lease, e = securefs.OpenRootFile(base.root, j.leaseName(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, Err
	}
	if !securefs.Private(j.lease, false) || journalLock(j.lease) != nil || j.lease.Sync() != nil || securefs.SyncDirectory(base.root) != nil {
		j.poison()
		return nil, Err
	}
	j.intent.Lease, e = securefs.Identity(j.lease)
	if e != nil || j.append("intent", "", nil) != nil {
		return nil, Err
	}
	keep = true
	return j, nil
}

func loadV2Journal(directory string, b v2Binding) (*v2Journal, error) {
	if !b.valid() {
		return nil, Err
	}
	base, e := journalRoot(directory)
	if e != nil {
		return nil, Err
	}
	j := &v2Journal{base: base, intent: v2Intent{Binding: b, Root: base.rootID}, ops: defaultV2IO(), recovered: true}
	keep := false
	defer func() {
		if !keep {
			j.close()
		}
	}()
	_, j.intent.Marker, e = v2Read(base.root, ".anv-runtime-state", 64)
	if e != nil {
		return nil, Err
	}
	j.lease, e = securefs.OpenRootFile(base.root, j.leaseName(), os.O_RDONLY, 0)
	if e != nil || !securefs.Private(j.lease, false) || journalLock(j.lease) != nil {
		return nil, Err
	}
	j.intent.Lease, e = securefs.Identity(j.lease)
	if e != nil {
		return nil, Err
	}
	j.records, j.state, e = j.replay()
	if e != nil || len(j.records) == 0 {
		return nil, Err
	}
	keep = true
	return j, nil
}
