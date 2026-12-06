package nativeapp

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"testing"
)

func peFixtureOffset(t *testing.T, f *pe.File, rva uint32, n int) int {
	t.Helper()
	for _, s := range f.Sections {
		if uint64(rva) >= uint64(s.VirtualAddress) && uint64(rva)+uint64(n) <= uint64(s.VirtualAddress)+uint64(s.Size) {
			return int(uint64(s.Offset) + uint64(rva) - uint64(s.VirtualAddress))
		}
	}
	t.Fatal("fixture RVA not file-backed")
	return 0
}

func TestNativeApplicationPEImportsAreClosedAndBounded(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			// These are real compiler-produced PE parser fixtures. A cross-build is
			// not native execution or a Windows platform acceptance result.
			image := testImageFor(t, "windows", architecture)
			f, e := pe.NewFile(bytes.NewReader(image))
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			header := f.OptionalHeader.(*pe.OptionalHeader64)
			descriptor := peFixtureOffset(t, f, header.DataDirectory[1].VirtualAddress, 20)
			name := peFixtureOffset(t, f, binary.LittleEndian.Uint32(image[descriptor+12:descriptor+16]), 13)
			if !bytes.EqualFold(image[name:name+12], []byte("kernel32.dll")) {
				t.Fatal("fixture did not supply real kernel32 import")
			}
			lookup := peFixtureOffset(t, f, binary.LittleEndian.Uint32(image[descriptor:descriptor+4]), 8)
			address := peFixtureOffset(t, f, binary.LittleEndian.Uint32(image[descriptor+16:descriptor+20]), 8)
			optional := int(binary.LittleEndian.Uint32(image[0x3c:0x40])) + 4 + 20
			for _, mode := range []string{"unreviewed-library", "unmapped-name", "unmapped-lookup", "unterminated-name", "unterminated-directory", "different-address-table", "bound-descriptor", "overlapping-sections", "ordinal-positive"} {
				t.Run(mode, func(t *testing.T) {
					changed := bytes.Clone(image)
					switch mode {
					case "unreviewed-library":
						copy(changed[name:name+12], []byte("unreview.dll"))
					case "unmapped-name":
						binary.LittleEndian.PutUint32(changed[descriptor+12:descriptor+16], 0xfffffff0)
					case "unmapped-lookup":
						binary.LittleEndian.PutUint32(changed[descriptor:descriptor+4], 0xfffffff0)
					case "unterminated-name":
						for i := 0; i < 260; i++ {
							changed[name+i] = 'X'
						}
					case "unterminated-directory":
						binary.LittleEndian.PutUint32(changed[optional+112+8+4:optional+112+8+8], 20)
					case "different-address-table":
						binary.LittleEndian.PutUint64(changed[address:address+8], 0)
					case "bound-descriptor":
						binary.LittleEndian.PutUint32(changed[descriptor+4:descriptor+8], 1)
					case "overlapping-sections":
						if len(f.Sections) < 2 {
							t.Fatal("section positive")
						}
						sections := optional + int(f.SizeOfOptionalHeader)
						copy(changed[sections+40+12:sections+40+16], changed[sections+12:sections+16])
					case "ordinal-positive":
						binary.LittleEndian.PutUint64(changed[lookup:lookup+8], 1<<63|2)
						binary.LittleEndian.PutUint64(changed[address:address+8], 1<<63|2)
					}
					e := binaryTarget(changed, "windows", architecture)
					if (mode == "ordinal-positive") != (e == nil) {
						t.Fatal("PE import policy", mode, e)
					}
				})
			}
		})
	}
}
