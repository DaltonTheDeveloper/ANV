package guard

import (
	"archive/tar"
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func framedArchive(t *testing.T, name string, data []byte, pax map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(data)), PAXRecords: pax}
	if len(pax) > 0 {
		h.Format = tar.FormatPAX
		h.ModTime = time.Unix(1, 123)
	}
	if e := w.WriteHeader(h); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write(data); e != nil {
		t.Fatal(e)
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func TestWorkFileRequiresCompletePhysicalFraming(t *testing.T) {
	for _, data := range [][]byte{nil, []byte("synthetic\n"), bytes.Repeat([]byte{0}, 1536), bytes.Repeat([]byte("x"), 512)} {
		b := framedArchive(t, "file.txt", data, nil)
		for n := 0; n < len(b); n++ {
			if _, e := workFile(b[:n], "file.txt"); e == nil {
				t.Fatalf("truncated framing accepted size=%d cut=%d", len(data), n)
			}
		}
		if got, e := workFile(b, "file.txt"); e != nil || !bytes.Equal(got, data) {
			t.Fatal("full framing control", e)
		}
		if _, e := workFile(append(append([]byte{}, b...), make([]byte, 512)...), "file.txt"); e != nil {
			t.Fatal("whole zero padding refused")
		}
		if _, e := workFile(append(append([]byte{}, b...), 0), "file.txt"); e == nil {
			t.Fatal("partial trailing block accepted")
		}
	}
}
func TestWorkFilePOSIXMetadataAndExtensionRefusals(t *testing.T) {
	name := "file.txt"
	for _, pax := range []map[string]string{{"mtime": "1.000000123"}, {"ctime": "1.5"}, {"atime": "1.5"}} {
		b := framedArchive(t, name, []byte("synthetic\n"), pax)
		if _, e := workFile(b, name); e != nil {
			t.Fatal("POSIX metadata control", e)
		}
		if _, e := workFile(b[:len(b)-1024], name); e == nil {
			t.Fatal("PAX archive without footer accepted")
		}
	}
	for _, key := range []string{"SCHILY.xattr.user.test", "vendor.record", "GNU.sparse.name"} {
		b := append(rawPAX(t, paxRecord(key, "synthetic")), framedArchive(t, name, nil, nil)...)
		if !bytes.Contains(b, []byte(key+"=")) {
			t.Fatal("forbidden record omitted from test")
		}
		if _, e := workFile(b, name); e == nil {
			t.Fatal("unsupported extension", key)
		}
	}
	long := string(bytes.Repeat([]byte("a"), 120)) + ".txt"
	b := framedArchive(t, long, []byte("synthetic"), nil)
	if _, e := workFile(b, long); e != nil {
		t.Fatal("bounded long-path PAX control", e)
	}
}

func paxRecord(key, value string) []byte {
	body := " " + key + "=" + value + "\n"
	n := len(body) + 1
	for len(strconv.Itoa(n))+len(body) != n {
		n = len(strconv.Itoa(n)) + len(body)
	}
	return []byte(strconv.Itoa(n) + body)
}

// tar.Writer filters reserved GNU sparse keys. Create the physical POSIX
// extension using a regular header, then change its type and checksum.
func rawPAX(t *testing.T, records []byte) []byte {
	t.Helper()
	b := framedArchive(t, "pax-local", records, nil)
	b = b[:len(b)-1024]
	b[156] = 'x'
	for i := 148; i < 156; i++ {
		b[i] = ' '
	}
	sum := 0
	for _, v := range b[:512] {
		sum += int(v)
	}
	copy(b[148:156], []byte(fmt.Sprintf("%06o\x00 ", sum)))
	return b
}
func TestWorkFilePhysicalPAXPaddingAndRecords(t *testing.T) {
	file := framedArchive(t, "file.txt", []byte("synthetic\n"), nil)
	valid := rawPAX(t, paxRecord("mtime", "1.25"))
	if _, e := workFile(append(append([]byte{}, valid...), file...), "file.txt"); e != nil {
		t.Fatal("physical PAX control", e)
	}
	badPad := append([]byte{}, valid...)
	badPad[512+len(paxRecord("mtime", "1.25"))] = 'x'
	for _, prefix := range [][]byte{badPad, append(rawPAX(t, paxRecord("vendor.forbidden", "synthetic")), valid...), rawPAX(t, append(paxRecord("mtime", strings.Repeat("1", 65)), paxRecord("mtime", "1.25")...)), rawPAX(t, append(paxRecord("path", "file.txt"), paxRecord("path", "file.txt")...))} {
		if _, e := workFile(append(append([]byte{}, prefix...), file...), "file.txt"); e == nil {
			t.Fatal("ambiguous physical extension accepted")
		}
	}
}
