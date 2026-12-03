package nativeapp

import (
	"encoding/binary"
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

// FILE_STREAM_INFO contains LARGE_INTEGER fields. Its native query buffer must
// retain eight-byte alignment; a byte array alone provides alignment one.
type applicationStreamBuffer [128]uint64

func (b *applicationStreamBuffer) bytes() []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), 1024)
}

func applicationAttributes(f *os.File) error {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_ENCRYPTED|windows.FILE_ATTRIBUTE_COMPRESSED|windows.FILE_ATTRIBUTE_OFFLINE) != 0 {
		return Err
	}
	// Additional streams, including Mark-of-the-Web, must not disappear in a
	// bundle copy. Query the exact opened handle, never a second path lookup.
	var storage applicationStreamBuffer
	streams := storage.bytes()
	if windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileStreamInfo, &streams[0], uint32(len(streams))) != nil {
		return Err
	}
	if binary.LittleEndian.Uint32(streams[:4]) != 0 || binary.LittleEndian.Uint32(streams[4:8]) != 14 {
		return Err
	}
	defaultStream := []byte{':', 0, ':', 0, '$', 0, 'D', 0, 'A', 0, 'T', 0, 'A', 0}
	for i, b := range defaultStream {
		if streams[24+i] != b {
			return Err
		}
	}
	fi, e := f.Stat()
	if e != nil || fi.Size() < 0 || binary.LittleEndian.Uint64(streams[8:16]) != uint64(fi.Size()) {
		return Err
	}
	return nil
}

func applicationReadOnly(f *os.File, _ bool) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_READONLY != 0
}
