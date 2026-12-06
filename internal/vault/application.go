package vault

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	aa "github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func applicationRead(r *os.Root, name string) ([]byte, string, error) {
	f, e := securefs.OpenRootFile(r, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, "", Err
	}
	before, se := f.Stat()
	id, ie := securefs.Identity(f)
	if se != nil || ie != nil || !securefs.Private(f, false) || !securefs.SingleLink(f) || before.Size() < 1 || before.Size() > 1048704 {
		f.Close()
		return nil, "", Err
	}
	raw, re := io.ReadAll(io.LimitReader(f, 1048705))
	after, ae := f.Stat()
	private := securefs.Private(f, false)
	ce := f.Close()
	if re != nil || ae != nil || ce != nil || !private || int64(len(raw)) != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		clear(raw)
		return nil, "", Err
	}
	named, e := securefs.OpenRootFile(r, name, os.O_RDONLY, 0)
	if e != nil {
		clear(raw)
		return nil, "", Err
	}
	nid, ne := securefs.Identity(named)
	nc := named.Close()
	if ne != nil || nc != nil || nid != id {
		clear(raw)
		return nil, "", Err
	}
	return raw, id, nil
}

// ApplicationBinding does not decrypt a vault or read its unlock key.
func ApplicationBinding(r *os.Root) (aa.RootBinding, error) {
	if r == nil || !securefs.PrivateRoot(r) {
		return aa.RootBinding{}, Err
	}
	id, e := securefs.RootIdentity(r)
	if e != nil {
		return aa.RootBinding{}, Err
	}
	named, e := PrivateRoot(r.Name())
	if e != nil {
		return aa.RootBinding{}, Err
	}
	nid, ne := securefs.RootIdentity(named)
	ce := named.Close()
	if ne != nil || ce != nil || nid != id {
		return aa.RootBinding{}, Err
	}
	pub, _, e := applicationRead(r, "owner.pub")
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return aa.RootBinding{}, Err
	}
	encrypted, _, e := applicationRead(r, "vault.bin")
	if e != nil {
		return aa.RootBinding{}, Err
	}
	defer clear(encrypted)
	b := aa.RootBinding{OS: runtime.GOOS, Architecture: runtime.GOARCH, Identity: id, AuthoritySHA256: aa.Hash(pub), VaultSHA256: aa.Hash(encrypted)}
	if !b.Valid() {
		return aa.RootBinding{}, Err
	}
	return b, nil
}

func SignApplication(r *os.Root, raw []byte, expected string) ([]byte, error) {
	p, e := aa.Decode(raw, time.Now())
	if e != nil || aa.Hash(raw) != expected {
		return nil, Err
	}
	b, e := ApplicationBinding(r)
	if e != nil || p.Root != b {
		return nil, Err
	}
	key, e := signingPrivate(r)
	if e != nil {
		return nil, Err
	}
	defer clear(key)
	sig, e := aa.Sign(raw, ed25519.PrivateKey(key), time.Now())
	if e != nil {
		return nil, Err
	}
	after, e := ApplicationBinding(r)
	if e != nil || after != b {
		return nil, Err
	}
	return sig, nil
}

// ApplicationAttempt owns one durable spent reservation. The caller retains
// the private root until completion; neither failure nor connection loss refunds it.
type ApplicationAttempt struct {
	root                 *os.Root
	verified             aa.Verified
	receiptID            string
	authorityID, vaultID string
	started, resolved    atomic.Bool
}

func ReserveApplication(r *os.Root, raw, sig []byte) (*ApplicationAttempt, error) {
	pub, e := read(r, "owner.pub")
	if e != nil {
		return nil, Err
	}
	v, e := aa.Verify(aa.Proof{Plan: raw, Signature: sig, Authority: pub}, time.Now())
	if e != nil {
		return nil, Err
	}
	b, e := ApplicationBinding(r)
	if e != nil || b != v.Plan().Root {
		return nil, Err
	}
	name := "application-used-" + v.Receipt()
	if privateWrite(r, name, []byte("ANV-GUARDED-APPLICATION-SPENT-1\n")) != nil {
		return nil, Err
	}
	f, e := securefs.OpenRootFile(r, name, os.O_RDONLY, 0)
	if e != nil {
		return nil, Err
	}
	id, ie := securefs.Identity(f)
	ce := f.Close()
	if ie != nil || ce != nil {
		return nil, Err
	}
	a := &ApplicationAttempt{root: r, verified: v, receiptID: id}
	_, a.authorityID, e = applicationRead(r, "owner.pub")
	if e != nil {
		return nil, Err
	}
	enc, vid, e := applicationRead(r, "vault.bin")
	clear(enc)
	if e != nil {
		return nil, Err
	}
	a.vaultID = vid
	if !a.Current() {
		return nil, Err
	}
	return a, nil
}
func (a *ApplicationAttempt) Proof() aa.Proof {
	if a == nil {
		return aa.Proof{}
	}
	return a.verified.Proof()
}
func (a *ApplicationAttempt) Current() bool {
	if a == nil || !a.verified.Current(time.Now()) {
		return false
	}
	b, e := ApplicationBinding(a.root)
	if e != nil || b != a.verified.Plan().Root {
		return false
	}
	pub, pid, pe := applicationRead(a.root, "owner.pub")
	enc, vid, ve := applicationRead(a.root, "vault.bin")
	clear(pub)
	clear(enc)
	if pe != nil || ve != nil || pid != a.authorityID || vid != a.vaultID {
		return false
	}
	f, e := securefs.OpenRootFile(a.root, "application-used-"+a.verified.Receipt(), os.O_RDONLY, 0)
	if e != nil {
		return false
	}
	id, ie := securefs.Identity(f)
	good := securefs.Private(f, false) && securefs.SingleLink(f)
	ce := f.Close()
	raw, re := read(a.root, "application-used-"+a.verified.Receipt())
	return ie == nil && ce == nil && re == nil && good && id == a.receiptID && bytes.Equal(raw, []byte("ANV-GUARDED-APPLICATION-SPENT-1\n"))
}
func (a *ApplicationAttempt) Begin() error {
	if a == nil || !a.started.CompareAndSwap(false, true) || !a.Current() {
		return Err
	}
	return nil
}

// ResolveKeyFile is intentionally called only by the checked Ready path. It
// cannot be reused, including after failed key intake. Values never leave as a map.
func (a *ApplicationAttempt) ResolveKeyFile(name string, request aa.BootstrapRequest) (aa.SelectedValues, error) {
	if a == nil || !a.started.Load() || !a.resolved.CompareAndSwap(false, true) || !a.Current() {
		return aa.SelectedValues{}, Err
	}
	expected, e := aa.Bootstrap(a.verified, request.Nonce)
	if e != nil {
		return aa.SelectedValues{}, Err
	}
	eb, _ := json.Marshal(expected)
	rb, _ := json.Marshal(request)
	if !bytes.Equal(eb, rb) {
		return aa.SelectedValues{}, Err
	}
	key, e := KeyFile(name)
	if e != nil {
		return aa.SelectedValues{}, Err
	}
	defer clear(key)
	encrypted, m, archive, e := loadGeneration(a.root, key, false)
	if archive != nil {
		defer archive.clear()
	}
	defer clear(encrypted)
	if e != nil || aa.Hash(encrypted) != a.verified.Plan().Root.VaultSHA256 {
		return aa.SelectedValues{}, Err
	}
	selected := make(map[string]string, len(request.Names))
	for _, n := range request.Names {
		x, ok := m[n]
		if !ok {
			return aa.SelectedValues{}, Err
		}
		selected[n] = x
	}
	defer func() {
		for n := range m {
			delete(m, n)
		}
		for n := range selected {
			delete(selected, n)
		}
	}()
	values, e := aa.Select(request, selected)
	if e != nil || !a.Current() {
		values.Clear()
		return aa.SelectedValues{}, Err
	}
	return values, nil
}
