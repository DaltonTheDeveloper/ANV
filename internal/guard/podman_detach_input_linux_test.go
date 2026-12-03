//go:build linux

package guard

import (
	"bytes"
	"testing"
)

func TestPodmanDetachInputPartitions(t *testing.T) {
	for _, data := range [][]byte{[]byte("hello\n"), {0x11}, {0x10, 'x', 0x11}, {0x10, 0x10, 'x'}, {0x10, 0x11}, {'a', 0x10, 0x11, 'z'}, {0x10, 0x10, 0x11}, {0x10, 'x', 0x10, 0x11, 'z'}} {
		// Every partition of each stream: a carry is a single private byte,
		// never a borrowed slice. Empty reads cannot flush that prefix.
		for cuts := 0; cuts < 1<<(len(data)-1); cuts++ {
			var p podmanTTYDetachInput
			var forwarded []byte
			detached, start := false, 0
			for i := 0; i < len(data); i++ {
				if i != len(data)-1 && cuts&(1<<i) == 0 {
					continue
				}
				if out, d := p.feed(nil); len(out) != 0 || d {
					t.Fatal("empty read changed detach state")
				}
				chunk := data[start : i+1]
				out, d := p.feed(chunk)
				start = i + 1
				if len(out) > len(chunk)+1 {
					t.Fatal("unbounded detached input output")
				}
				if d {
					detached = true
					break
				}
				forwarded = append(forwarded, out...)
			}
			want := bytes.Contains(data, []byte{0x10, 0x11})
			if detached != want {
				t.Fatalf("partition missed or invented detach: %x cuts%d", data, cuts)
			}
			if !want && (!bytes.Equal(forwarded, data) || p.prefix) {
				t.Fatalf("ordinary input changed: %x→%x", data, forwarded)
			}
			if want && bytes.Contains(forwarded, []byte{0x10, 0x11}) {
				t.Fatal("reserved sequence forwarded")
			}
		}
	}
	var overlap podmanTTYDetachInput
	if out, d := overlap.feed([]byte{0x10}); len(out) != 0 || d {
		t.Fatal("overlap carry")
	}
	if out, d := overlap.feed([]byte{0x10, 0x11, 'z'}); !d || !bytes.Equal(out, []byte{0x10}) {
		t.Fatal("overlap lost literal prefix or reserved pair", out, d)
	}
	var pending podmanTTYDetachInput
	if out, d := pending.feed([]byte{0x10}); len(out) != 0 || d || !pending.prefix {
		t.Fatal("lone prefix not held")
	}
	if out, d := pending.feed(nil); len(out) != 0 || d || !pending.prefix {
		t.Fatal("empty read flushed pending prefix")
	}
	chunk := bytes.Repeat([]byte{'x'}, 16384)
	out, d := pending.feed(chunk)
	if d || len(out) != 16385 || out[0] != 0x10 || !bytes.Equal(out[1:], chunk) || pending.prefix {
		t.Fatal("full read plus carried byte corrupted")
	}
	if out, d := pending.feed([]byte{0x10, 0x11}); !d || len(out) != 0 {
		t.Fatal("detach after byte-boundary positive missed")
	}
}
