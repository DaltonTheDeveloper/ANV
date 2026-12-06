// anv-application-bootstrap is an image-only PID1 supervisor. It has no vault,
// network, signing, enrollment, host execution or value-export interface.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 1 {
		os.Exit(1)
	}
	native, err := newNativeState()
	if err != nil {
		os.Exit(1)
	}
	// An independent init watchdog also retires the private namespace if input,
	// application Wait, output delivery or ordinary cancellation stops progress.
	// Unknown kernel/daemon retirement is still the worker's retained failure.
	timer := time.AfterFunc(30*time.Second, func() { os.Exit(1) })
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
			os.Exit(1)
		case <-done:
		}
	}()
	hooks := sessionHooks{now: time.Now, admit: native.admit, execute: native.execute,
		arm: func(deadline time.Time) error {
			if !timer.Stop() || !time.Now().Before(deadline) {
				return errRefused
			}
			timer.Reset(time.Until(deadline))
			return nil
		}}
	passed := serve(ctx, os.Stdin, os.Stdout, hooks)
	nativeClosed := native.close()
	outClosed := os.Stdout.Close()
	errClosed := os.Stderr.Close()
	if nativeClosed != nil || outClosed != nil || errClosed != nil {
		passed = false
	}
	// Keep the watchdog armed until every normal closure/output predicate has
	// completed. Stopping it never grants unresolved child/namespace cleanup.
	if !timer.Stop() || ctx.Err() != nil {
		passed = false
	}
	close(done)
	<-watcherDone
	if ctx.Err() != nil {
		passed = false
	}
	stop()
	if !passed {
		os.Exit(1)
	}
	os.Exit(0)
}
