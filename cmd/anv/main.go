package main

import (
	"context"
	"fmt"
	"github.com/DaltonTheDeveloper/ANV/internal/guard"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"github.com/DaltonTheDeveloper/ANV/internal/vault"
)

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		_, e := fmt.Fprintln(out, "anv 0.1.0-dev (experimental; incomplete)")
		return e
	}
	if len(args) >= 3 && args[0] == "guard" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return guard.Run(ctx, args[1], args[2:], out, os.Stderr)
	}

	if len(args) >= 4 && args[0] == "stage" {
		digest, e := stage.Create(args[1], args[2], args[3:])
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, digest)
		return e
	}
	if len(args) == 5 && args[0] == "export" {
		patch, e := stage.Export(args[1], args[2], args[3])
		if e != nil {
			return e
		}
		f, e := os.OpenFile(args[4], os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return vault.Err
		}
		_, e = f.Write(patch)
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil || ce != nil {
			return vault.Err
		}
		_, e = fmt.Fprintln(out, "patch exported for review")
		return e
	}
	if len(args) < 2 {
		return vault.Err
	}
	if args[0] != "import" && args[0] != "list" && args[0] != "doctor" {
		return vault.Err
	}
	if (args[0] == "import" && len(args) != 4) || (args[0] != "import" && len(args) != 2) {
		return vault.Err
	}
	k, e := vault.Key(in)
	if e != nil {
		return vault.Err
	}
	defer clear(k)
	dir := args[1]
	if args[0] == "import" {
		dir = args[2]
	}
	r, e := vault.PrivateRoot(dir)
	if e != nil {
		return vault.Err
	}
	defer r.Close()
	if args[0] == "import" {
		f, e := os.OpenFile(args[1], os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return vault.Err
		}
		fi, e := f.Stat()
		if e != nil || !fi.Mode().IsRegular() || fi.Size() > 1048576 {
			f.Close()
			return vault.Err
		}
		p, e := io.ReadAll(io.LimitReader(f, 1048577))
		f.Close()
		if e != nil || len(p) > 1048576 {
			return vault.Err
		}
		defer clear(p)
		refs, e := vault.Import(r, k, p)
		if e != nil {
			return vault.Err
		}
		pub, e := os.OpenFile(args[3], os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0644)
		if e != nil {
			return vault.Err
		}
		_, e = io.WriteString(pub, refs)
		if e == nil {
			e = pub.Sync()
		}
		ce := pub.Close()
		if e != nil || ce != nil {
			return vault.Err
		}
		_, e = fmt.Fprintln(out, "imported")
		return e
	}
	names, e := vault.Names(r, k)
	if e != nil {
		return vault.Err
	}
	if args[0] == "doctor" {
		_, e = fmt.Fprintln(out, "vault: ok")
		return e
	}
	for _, n := range names {
		if _, e = fmt.Fprintln(out, n); e != nil {
			return e
		}
	}
	return nil
}
func main() {
	if run(os.Args[1:], os.Stdin, os.Stdout) != nil {
		fmt.Fprintln(os.Stderr, "ANV: operation refused (invalid input, permissions, or incomplete feature)")
		os.Exit(1)
	}
}
