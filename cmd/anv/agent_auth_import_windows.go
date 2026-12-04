package main

import (
	"context"
	"io"
	"os"
	"time"
	"unsafe"

	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"golang.org/x/sys/windows"
)

var agentAuthPeekNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")

type nativeAgentAuthPipe struct {
	handle   windows.Handle
	closed   bool
	closeErr error
}

func openAgentAuthPipe(input io.Reader) (agentAuthPipe, error) {
	f, ok := input.(*os.File)
	if !ok || f == nil {
		return nil, stage.Err
	}
	raw, e := f.SyscallConn()
	if e != nil {
		return nil, stage.Err
	}
	p := &nativeAgentAuthPipe{}
	var inner error
	e = raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		kind, fe := windows.GetFileType(h)
		if fe != nil || kind != windows.FILE_TYPE_PIPE {
			inner = stage.Err
			return
		}
		inner = windows.DuplicateHandle(windows.CurrentProcess(), h, windows.CurrentProcess(), &p.handle, 0, false, windows.DUPLICATE_SAME_ACCESS)
	})
	if e != nil || inner != nil || p.handle == 0 || validateAgentAuthPipeHandle(p.handle) != nil || agentAuthPeekNamedPipe.Find() != nil {
		_ = p.Close()
		return nil, stage.Err
	}
	return p, nil
}

func validateAgentAuthPipeHandle(handle windows.Handle) error {
	// FILE_TYPE_PIPE also covers remote named pipes. Require the kernel's
	// locality response on this exact owned handle before any synchronous Peek.
	// Unsupported native queries fail closed; there is no name/PID fallback.
	// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryinformationfile
	const fileIsRemoteDeviceInformation = 51
	remote := byte(1)
	var status windows.IO_STATUS_BLOCK
	if windows.NtQueryInformationFile(handle, &status, &remote, 1, fileIsRemoteDeviceInformation) != nil || status.Information != 1 || remote != 0 {
		return stage.Err
	}
	var flags, mode uint32
	if windows.GetNamedPipeInfo(handle, &flags, nil, nil, nil) != nil || flags&^windows.PIPE_SERVER_END != 0 || windows.GetNamedPipeHandleState(handle, &mode, nil, nil, nil, nil, 0) != nil || mode&^windows.PIPE_NOWAIT != 0 {
		return stage.Err
	}
	// Only local byte-stream/byte-read pipes qualify. In particular, native
	// message pipes and unknown pipe modes are never reconfigured into scope.
	return nil
}

func (p *nativeAgentAuthPipe) Read(ctx context.Context, dst []byte) (int, error) {
	for {
		if ctx.Err() != nil || p.closed || len(dst) == 0 {
			return 0, stage.Err
		}
		var available uint32
		ok, _, peekErr := agentAuthPeekNamedPipe.Call(uintptr(p.handle), 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
		if ok == 0 {
			if peekErr == windows.ERROR_BROKEN_PIPE {
				return 0, io.EOF
			}
			return 0, stage.Err
		}
		if available != 0 {
			// Dedicated single-consumer pipe: no other reader may drain bytes
			// between Peek and this bounded ReadFile. Never change pipe mode.
			limit := len(dst)
			if uint64(limit) > uint64(available) {
				limit = int(available)
			}
			var n uint32
			e := windows.ReadFile(p.handle, dst[:limit], &n, nil)
			if n > uint32(limit) {
				return 0, stage.Err
			}
			if e == nil || e == windows.ERROR_MORE_DATA {
				if n == 0 {
					return 0, stage.Err
				}
				return int(n), nil
			}
			if e == windows.ERROR_BROKEN_PIPE {
				return int(n), io.EOF
			}
			return 0, stage.Err
		}
		// A successful Peek with no data is not EOF. Wait for bytes, a broken
		// writer, cancellation or the bounded input deadline, without a goroutine.
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, stage.Err
		case <-timer.C:
		}
	}
}

func (p *nativeAgentAuthPipe) Close() error {
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	if p.handle != 0 && windows.CloseHandle(p.handle) != nil {
		p.closeErr = stage.Err
	}
	return p.closeErr
}
