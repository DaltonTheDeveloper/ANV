package guard

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPodmanArchiveClosedPathAndBoundedResponse(t *testing.T) {
	id := strings.Repeat("a", 64)
	payload := framedArchive(t, "file.txt", []byte("synthetic\n"), nil)
	dial, count := operationWire(t, operationResponse(200, string(payload)), func(r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v4.9.3/libpod/containers/"+id+"/archive" || len(r.URL.Query()) != 1 || r.URL.Query().Get("path") != "/work/dir/file.txt" {
			t.Error("archive selection escaped fixed query")
		}
	})
	got, e := podmanArchiveGET(context.Background(), id, "dir/file.txt", dial, func(context.Context) error { return nil })
	if e != nil || !bytes.Equal(got, payload) || count.Load() != 1 {
		t.Fatal("archive wire control", e)
	}
	for _, relative := range []string{"../outside", "/absolute", ".git/config", "a//b", "*", "a?rename=b"} {
		dial, count := operationWire(t, operationResponse(200, string(payload)), nil)
		if _, e := podmanArchiveGET(context.Background(), id, relative, dial, func(context.Context) error { return nil }); e == nil || count.Load() != 0 {
			t.Fatal("unlisted archive path dialed", relative)
		}
	}
	for _, response := range []string{operationResponse(307, ""), operationResponse(500, "{}"), "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nshort", operationResponse(200, strings.Repeat("x", workFileLimit+65537)), strings.Replace(operationResponse(200, string(payload)), "Content-Type: application/json", "Content-Type: application/x-tar\r\nContent-Encoding: gzip", 1)} {
		dial, count := operationWire(t, response, nil)
		if _, e := podmanArchiveGET(context.Background(), id, "file.txt", dial, func(context.Context) error { return nil }); e == nil || count.Load() != 1 {
			t.Fatal("failed archive transfer accepted/replayed", e)
		}
	}
	dial, _ = operationWire(t, operationResponse(200, string(payload)), nil)
	var checks atomic.Int32
	if _, e := podmanArchiveGET(context.Background(), id, "file.txt", dial, func(context.Context) error {
		if checks.Add(1) > 1 {
			return Err
		}
		return nil
	}); e == nil {
		t.Fatal("post-request identity failure accepted")
	}
}
func TestFrozenFileOwnerPolicy(t *testing.T) {
	valid := frozenFileIdentity{UID: 65534, GID: 65534, Links: 1, Size: workFileLimit, Mode: 0100600}
	if !valid.approved() {
		t.Fatal("owner policy control")
	}
	for _, bad := range []frozenFileIdentity{{UID: 0, GID: 65534, Links: 1}, {UID: 65534, GID: 0, Links: 1}, {UID: 65534, GID: 65534, Links: 2}, {UID: 65534, GID: 65534, Links: 1, Size: -1}, {UID: 65534, GID: 65534, Links: 1, Size: workFileLimit + 1}, {UID: 65534, GID: 65534, Links: 1, Mode: 04700}} {
		if bad.approved() {
			t.Fatal("foreign owner/type/budget policy accepted")
		}
	}
}
