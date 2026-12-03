package nativeapp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
	"golang.org/x/sys/windows"
)

// The fixture reports only a fixed stage and native code. In particular, an
// os.PathError must never turn its path or message into diagnostic output.
func logWindowsPrimitiveError(t *testing.T, stage string, e error) {
	t.Helper()
	var number syscall.Errno
	native := e == nil || errors.As(e, &number)
	t.Logf("synthetic primitive %s: failed=%t native_errno=%t errno=%d", stage, e != nil, native, uint32(number))
}

func TestWindowsNativeApplicationFilePrimitives(t *testing.T) {
	payload := []byte("synthetic keyless primitive\n")
	t.Run("source-default-stream", func(t *testing.T) {
		source, _ := privateSource(t, payload)
		f, e := securefs.OpenFile(source, os.O_RDONLY, 0)
		if e != nil {
			logWindowsPrimitiveError(t, "source-open", e)
			t.Fatal("source open failed")
		}
		var info windows.ByHandleFileInformation
		infoError := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info)
		var streams [1024]byte
		streamError := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileStreamInfo, &streams[0], uint32(len(streams)))
		fi, statError := f.Stat()
		private := securefs.Private(f, false)
		expected := []byte{':', 0, ':', 0, '$', 0, 'D', 0, 'A', 0, 'T', 0, 'A', 0}
		logWindowsPrimitiveError(t, "source-info", infoError)
		logWindowsPrimitiveError(t, "source-stream-query", streamError)
		logWindowsPrimitiveError(t, "source-stat", statError)
		t.Logf("synthetic source: attrs=%08x private=%t next=%d name_bytes=%d default_name=%t stream_bytes=%d", info.FileAttributes, private, binary.LittleEndian.Uint32(streams[:4]), binary.LittleEndian.Uint32(streams[4:8]), bytes.Equal(streams[24:38], expected), binary.LittleEndian.Uint64(streams[8:16]))
		sizeOK := statError == nil && fi.Size() == int64(len(payload))
		if statError == nil {
			t.Logf("synthetic source stat bytes=%d", fi.Size())
		}
		attributes := applicationAttributes(f)
		closed := f.Close()
		logWindowsPrimitiveError(t, "source-close", closed)
		if infoError != nil || streamError != nil || statError != nil || !sizeOK || !private || attributes != nil || closed != nil {
			t.Fatal("source private/stat/attributes/close prerequisite")
		}
	})
	for _, mode := range []os.FileMode{0500, 0400} {
		name := "executable"
		if mode == 0400 {
			name = "manifest"
		}
		t.Run(name, func(t *testing.T) {
			_, destination := privateSource(t, payload)
			if securefs.MkdirPrivate(destination) != nil {
				t.Fatal("private output directory")
			}
			r, e := os.OpenRoot(destination)
			if e != nil {
				logWindowsPrimitiveError(t, "output-root-open", e)
				t.Fatal("output root open failed")
			}
			defer func() {
				if r.Close() != nil {
					t.Error("output root close failed")
				}
			}()
			if !securefs.PrivateRoot(r) {
				t.Fatal("output root not private")
			}
			out, e := securefs.OpenRootFile(r, "primitive", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				logWindowsPrimitiveError(t, "output-exclusive-open", e)
				t.Fatal("exclusive private output failed")
			}
			n, writeError := out.Write(payload)
			syncError := out.Sync()
			modeError := out.Chmod(mode)
			modeSyncError := out.Sync()
			closeError := out.Close()
			for _, result := range []struct {
				stage string
				e     error
			}{{"output-write", writeError}, {"output-data-sync", syncError}, {"output-readonly", modeError}, {"output-mode-sync", modeSyncError}, {"output-close", closeError}} {
				logWindowsPrimitiveError(t, result.stage, result.e)
			}
			if n != len(payload) || writeError != nil || syncError != nil || modeError != nil || modeSyncError != nil || closeError != nil {
				t.Fatal("read-only publication prerequisite")
			}
			read, e := securefs.OpenFile(filepath.Join(destination, "primitive"), os.O_RDONLY, 0)
			if e != nil {
				logWindowsPrimitiveError(t, "published-open", e)
				t.Fatal("published open failed")
			}
			private := securefs.Private(read, false)
			readonly := applicationReadOnly(read, mode == 0500)
			attributes := applicationAttributes(read)
			closed := read.Close()
			logWindowsPrimitiveError(t, "published-close", closed)
			if !private || !readonly || attributes != nil || closed != nil {
				t.Fatal("published private readonly/attributes/close prerequisite")
			}
		})
	}
}
