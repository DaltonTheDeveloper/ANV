package applicationapproval

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"
)

const (
	BootstrapKind        = "anv-application-bootstrap-1"
	BootstrapReadyKind   = "anv-application-bootstrap-ready-1"
	SelectedKind         = "anv-application-selected-values-1"
	BootstrapOutcomeKind = "anv-application-bootstrap-outcome-1"
)

type BootstrapRequest struct {
	Kind          string   `json:"kind"`
	Version       int      `json:"version"`
	Nonce         string   `json:"nonce"`
	RequestSHA256 string   `json:"request_sha256"`
	Argv          []string `json:"argv"`
	Names         []string `json:"names"`
	ExpiresUnix   int64    `json:"expires_unix"`
}

func (b BootstrapRequest) Valid(now time.Time) bool {
	return b.Kind == BootstrapKind && b.Version == 1 && Nonce(b.Nonce) && Digest(b.RequestSHA256) && ArgvValid(b.Argv) && NamesValid(b.Names) && b.ExpiresUnix > now.Unix() && b.ExpiresUnix <= now.Add(MaxLifetime).Unix()
}
func Bootstrap(v Verified, nonce string) (BootstrapRequest, error) {
	if !v.Current(time.Now()) || !Nonce(nonce) {
		return BootstrapRequest{}, Err
	}
	p := v.Plan()
	return BootstrapRequest{BootstrapKind, 1, nonce, v.RequestSHA256(), p.Argv, p.Keys, p.ExpiresUnix}, nil
}

type BootstrapReady struct {
	Kind          string `json:"kind"`
	Version       int    `json:"version"`
	Nonce         string `json:"nonce"`
	RequestSHA256 string `json:"request_sha256"`
}

func (b BootstrapReady) Matches(r BootstrapRequest) bool {
	return b == BootstrapReady{BootstrapReadyKind, 1, r.Nonce, r.RequestSHA256}
}

type Entry struct {
	Name  string `json:"name"`
	Value []byte `json:"value"`
}
type SelectedValues struct {
	Kind          string  `json:"kind"`
	Version       int     `json:"version"`
	Nonce         string  `json:"nonce"`
	RequestSHA256 string  `json:"request_sha256"`
	Entries       []Entry `json:"entries"`
}

func (v SelectedValues) Valid(r BootstrapRequest) bool {
	if v.Kind != SelectedKind || v.Version != 1 || v.Nonce != r.Nonce || v.RequestSHA256 != r.RequestSHA256 || len(v.Entries) != len(r.Names) || !r.Valid(time.Now()) {
		return false
	}
	total := 0
	for i, e := range v.Entries {
		if e.Name != r.Names[i] || e.Value == nil || len(e.Value) > ValueLimit || !utf8.Valid(e.Value) || bytes.IndexByte(e.Value, 0) >= 0 {
			return false
		}
		total += len(e.Value)
	}
	return total <= ValuesLimit
}
func (v *SelectedValues) Clear() {
	if v == nil {
		return
	}
	for i := range v.Entries {
		clear(v.Entries[i].Value)
	}
	*v = SelectedValues{}
}
func Select(r BootstrapRequest, m map[string]string) (SelectedValues, error) {
	if !r.Valid(time.Now()) || len(m) != len(r.Names) {
		return SelectedValues{}, Err
	}
	v := SelectedValues{Kind: SelectedKind, Version: 1, Nonce: r.Nonce, RequestSHA256: r.RequestSHA256, Entries: make([]Entry, 0, len(r.Names))}
	for _, n := range r.Names {
		x, ok := m[n]
		if !ok {
			v.Clear()
			return SelectedValues{}, Err
		}
		v.Entries = append(v.Entries, Entry{n, []byte(x)})
	}
	if !v.Valid(r) {
		v.Clear()
		return SelectedValues{}, Err
	}
	return v, nil
}

type BootstrapOutcome struct {
	Kind          string `json:"kind"`
	Version       int    `json:"version"`
	Nonce         string `json:"nonce"`
	RequestSHA256 string `json:"request_sha256"`
	Succeeded     bool   `json:"succeeded"`
}

func (b BootstrapOutcome) Matches(r BootstrapRequest) bool {
	return b.Kind == BootstrapOutcomeKind && b.Version == 1 && b.Nonce == r.Nonce && b.RequestSHA256 == r.RequestSHA256
}
func WriteFrame(w io.Writer, limit int, v any) error {
	if w == nil || limit < 1 || limit > SelectedLimit {
		return Err
	}
	raw, e := json.Marshal(v)
	defer clear(raw)
	if e != nil || len(raw) == 0 || len(raw) > limit {
		return Err
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(raw)))
	for _, p := range [][]byte{b[:], raw} {
		for len(p) > 0 {
			n, e := w.Write(p)
			if e != nil || n <= 0 || n > len(p) {
				return Err
			}
			p = p[n:]
		}
	}
	return nil
}
func ReadFrame(r io.Reader, limit int, v any) error {
	if r == nil || limit < 1 || limit > SelectedLimit {
		return Err
	}
	var b [4]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return Err
	}
	n := binary.BigEndian.Uint32(b[:])
	if n == 0 || uint64(n) > uint64(limit) {
		return Err
	}
	raw := make([]byte, int(n))
	defer clear(raw)
	if _, e := io.ReadFull(r, raw); e != nil || Canonical(raw, v) != nil {
		return Err
	}
	return nil
}
func EOF(r io.Reader) error {
	var b [1]byte
	n, e := r.Read(b[:])
	if n != 0 || e != io.EOF {
		return Err
	}
	return nil
}
