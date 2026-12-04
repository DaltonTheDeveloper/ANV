package nativeapp

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"testing"
)

func TestNativeApplicationMachOSystemCodeClosure(t *testing.T) {
	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			// Parse-only compiler fixtures; these do not execute a macOS program.
			image := testImageFor(t, "darwin", architecture)
			file, e := macho.NewFile(bytes.NewReader(image))
			if e != nil {
				t.Fatal(e)
			}
			defer file.Close()
			offset := 32
			library, uuid := -1, -1
			for _, load := range file.Loads {
				command := file.ByteOrder.Uint32(load.Raw()[:4])
				if command == 0xc {
					library = offset
				}
				if command == 0x1b {
					uuid = offset
				}
				offset += len(load.Raw())
			}
			if library < 0 || uuid < 0 {
				t.Fatal("actual OS library and UUID controls missing")
			}
			for _, mode := range []string{"external-library", "rpath", "loader-environment", "unknown-command"} {
				t.Run(mode, func(t *testing.T) {
					changed := bytes.Clone(image)
					switch mode {
					case "external-library":
						name := library + int(binary.LittleEndian.Uint32(changed[library+8:library+12]))
						end := bytes.IndexByte(changed[name:], 0)
						replacement := []byte("/tmp/unreviewed.dylib")
						if end < len(replacement) {
							t.Fatal("library fixture bound")
						}
						clear(changed[name : name+end])
						copy(changed[name:name+end], replacement)
					case "rpath", "loader-environment":
						command := uint32(0x8000001c)
						value := []byte("/tmp/evil\x00")
						if mode == "loader-environment" {
							command = 0x27
							value = []byte("X=evil\x00")
						}
						binary.LittleEndian.PutUint32(changed[uuid:uuid+4], command)
						binary.LittleEndian.PutUint32(changed[uuid+8:uuid+12], 12)
						clear(changed[uuid+12 : uuid+24])
						copy(changed[uuid+12:uuid+24], value)
					case "unknown-command":
						binary.LittleEndian.PutUint32(changed[uuid:uuid+4], 0x7fffffdd)
					}
					if binaryTarget(changed, "darwin", architecture) == nil {
						t.Fatal("unsafe Mach-O loader input admitted", mode)
					}
				})
			}
		})
	}
}
