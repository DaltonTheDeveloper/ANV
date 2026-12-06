package nativeapp

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"path"
	"strings"
)

// This identifies a native image and rejects external application dependency
// paths. It is not a semantic proof of trusted code; owner review is required.
func binaryTarget(data []byte, platform, architecture string) error {
	if architecture != "amd64" && architecture != "arm64" {
		return Err
	}
	switch platform {
	case "linux":
		f, e := elf.NewFile(bytes.NewReader(data))
		if e != nil {
			return Err
		}
		defer f.Close()
		machine := elf.EM_X86_64
		if architecture == "arm64" {
			machine = elf.EM_AARCH64
		}
		if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB || f.Machine != machine || (f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN) {
			return Err
		}
		// Initial profile supports a self-contained executable. Dynamic/native
		// dependency bundles require a separately reviewed profile.
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
				return Err
			}
		}
	case "darwin":
		f, e := macho.NewFile(bytes.NewReader(data))
		if e != nil {
			return Err
		}
		defer f.Close()
		cpu := macho.CpuAmd64
		if architecture == "arm64" {
			cpu = macho.CpuArm64
		}
		if f.Cpu != cpu || f.Type != macho.TypeExec || f.Magic != macho.Magic64 {
			return Err
		}
		for _, load := range f.Loads {
			raw := load.Raw()
			if len(raw) < 8 {
				return Err
			}
			command := f.ByteOrder.Uint32(raw[:4])
			switch command {
			case 0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023: // all load/reexport dylib forms
				if len(raw) < 24 {
					return Err
				}
				offset := f.ByteOrder.Uint32(raw[8:12])
				if offset < 24 || uint64(offset) >= uint64(len(raw)) {
					return Err
				}
				end := bytes.IndexByte(raw[offset:], 0)
				if end < 0 {
					return Err
				}
				name := string(raw[offset:uint32(int(offset)+end)])
				if path.Clean(name) != name || !(strings.HasPrefix(name, "/usr/lib/") || strings.HasPrefix(name, "/System/Library/Frameworks/")) {
					return Err
				}
			case 0xe: // LC_LOAD_DYLINKER
				if len(raw) < 12 {
					return Err
				}
				offset := f.ByteOrder.Uint32(raw[8:12])
				if offset < 12 || uint64(offset) >= uint64(len(raw)) {
					return Err
				}
				end := bytes.IndexByte(raw[offset:], 0)
				if end < 0 || string(raw[offset:uint32(int(offset)+end)]) != "/usr/lib/dyld" {
					return Err
				}
			case 0x8000001c, 0x27, 0xd: // LC_RPATH, LC_DYLD_ENVIRONMENT, LC_ID_DYLIB
				return Err
			case 0x19, 0x2, 0xb, 0x22, 0x80000022, 0x1b, 0x80000028, 0x1d, 0x26, 0x29, 0x2a, 0x32, 0x24, 0x5, 0x80000033, 0x80000034:
				// Known image/relocation/signature metadata in native compiler
				// outputs. Unknown loader directives require a profile review.
			default:
				return Err
			}
		}
	case "windows":
		f, e := pe.NewFile(bytes.NewReader(data))
		if e != nil {
			return Err
		}
		defer f.Close()
		machine := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
		if architecture == "arm64" {
			machine = pe.IMAGE_FILE_MACHINE_ARM64
		}
		if f.Machine != machine || f.Characteristics&pe.IMAGE_FILE_DLL != 0 || f.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 {
			return Err
		}
		header, ok := f.OptionalHeader.(*pe.OptionalHeader64)
		if !ok {
			return Err
		}
		for _, index := range []int{11, 13, 14} {
			if header.DataDirectory[index].VirtualAddress != 0 || header.DataDirectory[index].Size != 0 {
				return Err
			}
		} // bound/delay imports and CLR
		if peSystemImports(f, header, data) != nil {
			return Err
		}
	default:
		return Err
	}
	return nil
}
