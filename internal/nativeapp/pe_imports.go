package nativeapp

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"strings"
)

// debug/pe.ImportedLibraries is a stub in the pinned Go toolchain. Parse this
// initial profile's unbound imports explicitly; malformed or ambiguous mapping
// is a refusal, never an empty dependency list.
func peSystemImports(f *pe.File, h *pe.OptionalHeader64, data []byte) error {
	if h.NumberOfRvaAndSizes != 16 || len(f.Sections) == 0 || len(f.Sections) > 96 || h.SectionAlignment < 4096 || h.SectionAlignment&(h.SectionAlignment-1) != 0 || h.SizeOfHeaders == 0 || uint64(h.SizeOfHeaders) > uint64(len(data)) {
		return Err
	}
	type region struct{ start, end, rawStart, rawEnd uint64 }
	regions := make([]region, 0, len(f.Sections))
	for _, s := range f.Sections {
		loaded := uint64(s.VirtualSize)
		if uint64(s.Size) > loaded {
			loaded = uint64(s.Size)
		}
		start := uint64(s.VirtualAddress)
		end := start + loaded
		align := uint64(h.SectionAlignment)
		end = (end + align - 1) &^ (align - 1)
		rawStart := uint64(s.Offset)
		rawEnd := rawStart + uint64(s.Size)
		if loaded == 0 || start%align != 0 || start < uint64(h.SizeOfHeaders) || end > uint64(h.SizeOfImage) || end > 1<<32 || rawEnd > uint64(len(data)) || s.Size != 0 && rawStart < uint64(h.SizeOfHeaders) {
			return Err
		}
		for _, p := range regions {
			if start < p.end && p.start < end || s.Size != 0 && p.rawStart < p.rawEnd && rawStart < p.rawEnd && p.rawStart < rawEnd {
				return Err
			}
		}
		regions = append(regions, region{start, end, rawStart, rawEnd})
	}
	view := func(address uint64, count int) ([]byte, error) {
		if address == 0 || count <= 0 || address+uint64(count) > 1<<32 {
			return nil, Err
		}
		for _, p := range regions {
			if address >= p.start && address+uint64(count) <= p.end {
				offset := address - p.start
				if offset+uint64(count) > p.rawEnd-p.rawStart {
					return nil, Err
				}
				return data[p.rawStart+offset : p.rawStart+offset+uint64(count)], nil
			}
		}
		return nil, Err
	}
	name := func(address uint64, limit int) (string, error) {
		b := make([]byte, 0, limit)
		for i := 0; i < limit; i++ {
			v, e := view(address+uint64(i), 1)
			if e != nil {
				return "", Err
			}
			if v[0] == 0 {
				if len(b) == 0 {
					return "", Err
				}
				return string(b), nil
			}
			if v[0] < 33 || v[0] > 126 {
				return "", Err
			}
			b = append(b, v[0])
		}
		return "", Err
	}
	d := h.DataDirectory[1]
	if d.VirtualAddress == 0 && d.Size == 0 {
		if h.DataDirectory[12].VirtualAddress != 0 || h.DataDirectory[12].Size != 0 {
			return Err
		}
		return nil
	}
	if d.VirtualAddress == 0 || d.Size < 20 || d.Size > 65536 {
		return Err
	}
	if _, e := view(uint64(d.VirtualAddress), int(d.Size)); e != nil {
		return Err
	}
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		offset := uint64(i * 20)
		if offset+20 > uint64(d.Size) {
			return Err
		}
		row, e := view(uint64(d.VirtualAddress)+offset, 20)
		if e != nil {
			return Err
		}
		if bytes.Equal(row, make([]byte, 20)) {
			if i == 0 {
				return Err
			}
			return nil
		}
		ilt := binary.LittleEndian.Uint32(row[:4])
		timestamp := binary.LittleEndian.Uint32(row[4:8])
		forward := binary.LittleEndian.Uint32(row[8:12])
		libraryRVA := binary.LittleEndian.Uint32(row[12:16])
		iat := binary.LittleEndian.Uint32(row[16:20])
		if ilt == 0 || iat == 0 || timestamp != 0 || forward != 0 {
			return Err
		}
		library, e := name(uint64(libraryRVA), 260)
		if e != nil {
			return Err
		}
		library = strings.ToLower(library)
		if (library != "kernel32.dll" && library != "ntdll.dll") || seen[library] {
			return Err
		}
		seen[library] = true
		terminal := false
		for n := 0; n < 4096; n++ {
			a, e := view(uint64(ilt)+uint64(n*8), 8)
			if e != nil {
				return Err
			}
			b, e := view(uint64(iat)+uint64(n*8), 8)
			if e != nil || !bytes.Equal(a, b) {
				return Err
			}
			value := binary.LittleEndian.Uint64(a)
			if value == 0 {
				if n == 0 {
					return Err
				}
				terminal = true
				break
			}
			if value&(1<<63) != 0 {
				if value&^uint64((1<<63)|65535) != 0 || value&65535 == 0 {
					return Err
				}
				continue
			}
			if value > 0xffffffff-2 {
				return Err
			}
			if _, e := view(value, 2); e != nil {
				return Err
			}
			if _, e := name(value+2, 256); e != nil {
				return Err
			}
		}
		if !terminal {
			return Err
		}
	}
	return Err
}
