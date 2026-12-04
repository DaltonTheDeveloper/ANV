package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
)

const agentAuthLimit = 16384
const agentAuthInputTimeout = 30 * time.Second

// The input must be a dedicated, single-consumer native pipe. No interactive
// prompt, environment lookup, arbitrary Reader goroutine or provider call is
// involved. Native readers own a duplicate, never the caller's descriptor.
type agentAuthPipe interface {
	Read(context.Context, []byte) (int, error)
	Close() error
}

func agentAuthParent(name string) (*os.Root, string, error) {
	if !onlineAgentPath(name) || !securefs.RelativeName(filepath.Base(name)) {
		return nil, "", stage.Err
	}
	parent := filepath.Dir(name)
	fi, e := os.Lstat(parent)
	if e != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, "", stage.Err
	}
	r, e := os.OpenRoot(parent)
	if e != nil {
		return nil, "", stage.Err
	}
	id, e := securefs.RootIdentity(r)
	if e != nil || !securefs.PrivateRoot(r) {
		_ = r.Close()
		return nil, "", stage.Err
	}
	return r, id, nil
}

func agentAuthParentCurrent(name, identity string) bool {
	r, id, e := agentAuthParent(name)
	if e != nil {
		return false
	}
	return r.Close() == nil && id == identity
}

func runAgentAuthImport(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) != 4 || args[0] != "agent-auth-import" || args[2] != "--stdin" || args[3] != "--separate-limited-account" || ctx.Err() != nil {
		return stage.Err
	}
	// Pin the private parent before consuming anything. The exclusive native
	// create below also refuses a destination introduced after this check.
	name := args[1]
	r, parentID, e := agentAuthParent(name)
	if e != nil {
		return stage.Err
	}
	defer r.Close()
	if _, e = r.Lstat(filepath.Base(name)); !os.IsNotExist(e) {
		return stage.Err
	}
	p, e := openAgentAuthPipe(input)
	if e != nil {
		return stage.Err
	}
	defer p.Close()
	readCtx, cancel := context.WithTimeout(ctx, agentAuthInputTimeout)
	defer cancel()
	// One optional LF or CRLF is accepted, plus one overrun byte. The entire
	// allocation, including unused capacity, is cleared on every return path.
	buffer := make([]byte, agentAuthLimit+3)
	defer clear(buffer)
	used := 0
	for {
		if readCtx.Err() != nil || used == len(buffer) {
			return stage.Err
		}
		n, re := p.Read(readCtx, buffer[used:])
		if n < 0 || n > len(buffer)-used {
			return stage.Err
		}
		used += n
		if re == io.EOF {
			break
		}
		if re != nil || n == 0 {
			return stage.Err
		}
	}
	// In particular, restore any native shared pipe flags before creating a
	// credential file. A restore/close error is sticky and suppresses success.
	if p.Close() != nil || readCtx.Err() != nil {
		return stage.Err
	}
	token := buffer[:used]
	if len(token) > 0 && token[len(token)-1] == '\n' {
		token = token[:len(token)-1]
		if len(token) > 0 && token[len(token)-1] == '\r' {
			token = token[:len(token)-1]
		}
	}
	if guard.ValidateLimitedProviderAuth(guard.LimitedProviderAuth{Purpose: guard.LimitedProviderAuthPurpose, Provider: "openai-codex", Token: token}) != nil || ctx.Err() != nil || !agentAuthParentCurrent(name, parentID) || !securefs.PrivateRoot(r) {
		return stage.Err
	}
	f, e := securefs.OpenRootFile(r, filepath.Base(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return stage.Err
	}
	// Failed partial publications are retained privately for owner inspection;
	// this command never removes, repairs or overwrites an existing name.
	id, ie := securefs.Identity(f)
	private := securefs.Private(f, false) && securefs.SingleLink(f)
	if ie != nil || !private {
		_ = f.Close()
		return stage.Err
	}
	n, we := f.Write(token)
	se := f.Sync()
	private = securefs.Private(f, false) && securefs.SingleLink(f)
	ce := f.Close()
	if n != len(token) || we != nil || se != nil || ce != nil || !private || securefs.SyncDirectory(r) != nil || ctx.Err() != nil {
		return stage.Err
	}
	stored, e := readOnlineAgentFile(name, agentAuthLimit)
	if e != nil {
		return stage.Err
	}
	defer clear(stored.raw)
	if stored.identity != id || !bytes.Equal(token, stored.raw) || !agentAuthParentCurrent(name, parentID) || !securefs.PrivateRoot(r) || ctx.Err() != nil || r.Close() != nil {
		return stage.Err
	}
	h := sha256.Sum256(token)
	digest := hex.EncodeToString(h[:]) + "\n"
	n, e = io.WriteString(output, digest)
	if e != nil || n != len(digest) || ctx.Err() != nil {
		return stage.Err
	}
	return nil
}
