package guard

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"time"
)

// Metadata only: the candidate handle is O_PATH on Linux. Contents come only
// from the bounded authenticated archive response after frozen path validation.
type frozenFileIdentity struct {
	Device, Inode, Links                               uint64
	Size                                               int64
	UID, GID, Mode                                     uint32
	MtimeSeconds, MtimeNanos, CtimeSeconds, CtimeNanos int64
}

func (f frozenFileIdentity) approved() bool {
	return f.UID == 65534 && f.GID == 65534 && f.Links == 1 && f.Size >= 0 && f.Size <= workFileLimit && f.Mode&07000 == 0
}

func podmanArchiveGET(ctx context.Context, id, relative string, dial func(context.Context, string, string) (net.Conn, error), current func(context.Context) error) ([]byte, error) {
	if !regexpContainerID(id) || !workPath(relative) || current(ctx) != nil {
		return nil, Err
	}
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: dial, Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, ResponseHeaderTimeout: 3 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return Err }}
	query := url.Values{"path": []string{"/work/" + relative}}
	req, e := http.NewRequestWithContext(child, "GET", "http://anv.invalid/v4.9.3/libpod/containers/"+id+"/archive?"+query.Encode(), nil)
	if e != nil {
		return nil, Err
	}
	response, e := client.Do(req)
	if e != nil {
		return nil, Err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, workFileLimit+65537))
	if e != nil || len(b) > workFileLimit+65536 || current(child) != nil {
		return nil, Err
	}
	return b, nil
}
func (w *podmanLifecycle) frozenFile(ctx context.Context, relative string, expected *kernelIdentity) ([]byte, error) {
	if w.journaled {
		return nil, Err
	}
	return w.frozenFileHeld(ctx, relative, expected, nil)
}

func (w *podmanLifecycle) frozenFileHeld(ctx context.Context, relative string, expected *kernelIdentity, held *kernelSession) ([]byte, error) {
	if w.journaled != (held != nil) {
		return nil, Err
	}
	if !workPath(relative) || w.execBlocked || w.owned(ctx) != nil {
		return nil, Err
	}
	workspace := kernelWorkspace{Name: w.volume, Label: "org.anv.run", Transaction: w.transaction}
	session := held
	if session == nil {
		_, fresh, e := w.api.holdKernel(ctx, w.cid, workspace, expected, true)
		if e != nil {
			return nil, e
		}
		session = fresh
		defer session.close()
	} else {
		if session.api != w.api || session.id != w.cid || session.workspace != workspace || expected == nil || session.identity != *expected {
			return nil, Err
		}
		if _, e := session.check(ctx, true); e != nil {
			return nil, e
		}
	}
	root := session.data
	candidate, identity, e := nativeFrozenCandidate(root, relative)
	if e != nil {
		return nil, workRefused("frozen selected path metadata")
	}
	defer candidate.Close()
	if !identity.approved() {
		return nil, workRefused("frozen selected path metadata")
	}
	raw, e := podmanArchiveGET(ctx, w.cid, relative, w.dial, w.api.current)
	if e != nil {
		return nil, e
	}
	content, e := workFile(raw, path.Base(relative))
	if e != nil || int64(len(content)) != identity.Size {
		return nil, Err
	}
	if nativeFrozenCurrent(root, relative, candidate, identity) != nil || session.held(ctx) != nil {
		return nil, Err
	}
	if _, e := session.check(ctx, true); e != nil {
		return nil, e
	}
	if session.held(ctx) != nil {
		return nil, Err
	}
	return content, nil
}
