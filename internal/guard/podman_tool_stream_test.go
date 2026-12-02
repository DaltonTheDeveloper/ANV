package guard

// Portable byte-stream controls only; actual trusted native tools are separate.
import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

type toolReadControl struct {
	source     io.Reader
	maximum    int
	read       int64
	writerUsed bool
}

func (r *toolReadControl) Read(p []byte) (int, error) {
	if len(p) > r.maximum {
		r.maximum = len(p)
	}
	n, e := r.source.Read(p)
	r.read += int64(n)
	return n, e
}
func (r *toolReadControl) WriteTo(io.Writer) (int64, error) {
	r.writerUsed = true
	return 0, errors.New("underlying WriterTo must not bypass bounded read")
}

type toolZeroReader struct {
	remaining int64
	chunk     int
	terminal  error
}

func (r *toolZeroReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		if r.terminal != nil {
			return 0, r.terminal
		}
		return 0, io.EOF
	}
	n := len(p)
	if r.chunk > 0 && n > r.chunk {
		n = r.chunk
	}
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	clear(p[:n])
	r.remaining -= int64(n)
	if r.remaining == 0 && r.terminal != nil {
		return n, r.terminal // Exercise nonempty final bytes with an error.
	}
	return n, nil
}

func TestServiceToolStreamingDigestParity(t *testing.T) {
	for _, size := range []int{0, 1, 17, 65535, 65536, 65537, 1048577} {
		data := make([]byte, size)
		for n := range data {
			data[n] = byte(n*31 + 7)
		}
		r := &toolReadControl{source: bytes.NewReader(data)}
		got, e := streamServiceToolDigest(r)
		if e != nil || got != serviceDigest(data) || r.read != int64(size) || r.maximum > 64<<10 || r.writerUsed {
			t.Fatal("full-byte/stream parity or bounded-buffer forwarding", size, e)
		}
	}
	for _, terminal := range []error{nil, io.EOF} {
		r := &toolReadControl{source: &toolZeroReader{remaining: 70003, chunk: 17, terminal: terminal}}
		got, e := streamServiceToolDigest(r)
		if e != nil || got != serviceDigest(make([]byte, 70003)) || r.read != 70003 || r.maximum > 64<<10 || r.writerUsed {
			t.Fatal("short/nonempty-final-EOF read parity", e)
		}
	}
}

func TestServiceToolStreamingDigestBoundsAndFaults(t *testing.T) {
	// Independently generated Python hashlib SHA256 of exact all-zero lengths.
	for _, row := range []struct {
		size   int64
		digest string
	}{
		{serviceToolByteLimit - 1, "b45542b945159c42079edc0122130457f5cf1ace5d34a5bff0ac26377d1ab33c"},
		{serviceToolByteLimit, "254bcc3fc4f27172636df4bf32de9f107f620d559b20d760197e452b97453917"},
		{serviceToolByteLimit + 1, ""},
		{serviceToolByteLimit + 4096, ""},
	} {
		r := &toolReadControl{source: &toolZeroReader{remaining: row.size}}
		got, e := streamServiceToolDigest(r)
		if got != row.digest || (e == nil) != (row.size <= serviceToolByteLimit) || r.maximum > 64<<10 || r.writerUsed || r.read > serviceToolByteLimit+1 {
			t.Fatal("actual max+1 bound/hash, including growth after stat", row.size, e)
		}
		if row.size > serviceToolByteLimit && r.read != serviceToolByteLimit+1 {
			t.Fatal("oversize accepted by stopping at the allowed byte count")
		}
	}
	for _, size := range []int64{0, 7, 65537} {
		for _, fault := range []error{io.ErrUnexpectedEOF, errors.New("synthetic read failure")} {
			r := &toolReadControl{source: &toolZeroReader{remaining: size, terminal: fault}}
			got, e := streamServiceToolDigest(r)
			if e == nil || got != "" || r.maximum > 64<<10 || r.writerUsed {
				t.Fatal("read failure exposed a usable partial digest", size)
			}
		}
	}
}

func TestServiceToolStreamingFreshSameHandle(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "synthetic-digest-")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	id, e := securefs.Identity(f)
	if e != nil {
		t.Fatal(e)
	}
	var previous string
	for _, value := range [][]byte{[]byte("synthetic-before"), []byte("synthetic-after!")} {
		if _, e := f.WriteAt(value, 0); e != nil {
			t.Fatal(e)
		}
		if _, e := f.Seek(0, io.SeekStart); e != nil {
			t.Fatal(e)
		}
		got, e := streamServiceToolDigest(f)
		now, identityError := securefs.Identity(f)
		if e != nil || identityError != nil || now != id || got != serviceDigest(value) || got == previous {
			t.Fatal("fresh same-inode content change was cached", e)
		}
		previous = got
	}
}
