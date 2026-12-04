//go:build linux

package guard

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

// Real private AF_UNIX/HTTP transport test, without a daemon, sudo, project or
// elevated process. The same peer-authenticated connection carries the request.
func TestPodmanAPIAuthenticatedRequestConnection(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("CONTAINER_HOST", "tcp://127.0.0.1:1")
	for _, fault := range []string{"positive", "refused-peer", "changed-after-read", "redirect", "oversize", "duplicate-json", "headers", "status", "deadline", "resource"} {
		t.Run(fault, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "api.sock")
			listener, e := net.Listen("unix", path)
			if e != nil {
				t.Fatal(e)
			}
			var requests, connections atomic.Int32
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "GET" || r.URL.Path != "/v4.9.3/libpod/version" || r.Host != "anv.invalid" {
					t.Error("unexpected request")
				}
				switch fault {
				case "redirect":
					http.Redirect(w, r, "http://127.0.0.1:1/foreign", 302)
					return
				case "oversize":
					io.WriteString(w, `{"padding":"`+strings.Repeat("x", 65536)+`"}`)
					return
				case "duplicate-json":
					io.WriteString(w, `{"Version":"4.9.3","Version":"foreign"}`)
					return
				case "headers":
					w.Header().Set("X-Padding", strings.Repeat("x", 17000))
				case "status":
					w.WriteHeader(500)
				case "deadline":
					<-r.Context().Done()
					return
				}
				io.WriteString(w, `{"Version":"4.9.3"}`)
			})}
			go server.Serve(listener)
			defer server.Close()
			dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, e := (&net.Dialer{}).DialContext(ctx, "unix", path)
				if e != nil {
					return nil, e
				}
				connections.Add(1)
				cred, e := unixPeerCredentials(conn)
				if e != nil || int(cred.Pid) != os.Getpid() || int(cred.Uid) != os.Geteuid() || fault == "refused-peer" {
					conn.Close()
					return nil, Err
				}
				return conn, nil
			}
			current := func(context.Context) error {
				if fault == "changed-after-read" {
					return Err
				}
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if fault == "deadline" {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
			}
			resource := "version"
			if fault == "resource" {
				resource = "../secrets"
			}
			b, e := podmanServiceGET(ctx, resource, dial, current)
			if fault == "positive" {
				if e != nil || string(b) != `{"Version":"4.9.3"}` || requests.Load() != 1 || connections.Load() != 1 {
					t.Fatal("same-connection positive control")
				}
			} else if e == nil {
				t.Fatal("unsafe response accepted")
			}
			if (fault == "refused-peer" || fault == "resource") && requests.Load() != 0 {
				t.Fatal("request sent before refusal")
			}
		})
	}
}

func TestPodmanAPILeaseRequiresActualExclusion(t *testing.T) {
	path := t.TempDir()
	r, e := os.OpenRoot(path)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	f, e := securefs.OpenRootFile(r, "service.lease", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	id, e := securefs.Identity(f)
	if e != nil {
		t.Fatal(e)
	}
	p := &podmanServiceRoot{root: r, path: path, profile: podmanProvision{Lease: id}}
	if serviceLeaseActive(p) {
		t.Fatal("unheld lease accepted")
	}
	if journalLock(f) != nil {
		t.Fatal("positive exclusive lease")
	}
	if !serviceLeaseActive(p) {
		t.Fatal("actual lease exclusion refused")
	}
	p.profile.Lease = "changed"
	if serviceLeaseActive(p) {
		t.Fatal("changed lease identity accepted")
	}
}

func TestPodmanAPIProcessBirthUsesNativeProcess(t *testing.T) {
	b, e := processBirth(os.Getpid())
	if e != nil || b == "" {
		t.Fatal("native process birth unavailable")
	}
	if _, e := processBirth(0); e == nil {
		t.Fatal("invalid PID accepted")
	}
}
