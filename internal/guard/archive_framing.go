package guard

import (
	"bytes"
	"strconv"
)

// Validate physical framing before archive/tar normalizes extension headers.
// Exactly one regular member and at most one local POSIX extension are allowed.
// Checksums and the logical file identity are still checked by archive/tar.
func workTarFraming(raw []byte, expected string) (int64, error) {
	if len(raw) > workFileLimit+65536 || len(raw)%512 != 0 {
		return 0, Err
	}
	position := 0
	pax := false
	for {
		if position > len(raw)-512 {
			return 0, Err
		}
		h := raw[position : position+512]
		if !bytes.Equal(h[257:263], []byte("ustar\x00")) || !bytes.Equal(h[263:265], []byte("00")) {
			return 0, Err
		}
		sizeText := bytes.Trim(h[124:136], "\x00 ")
		if len(sizeText) == 0 {
			return 0, Err
		}
		for _, b := range sizeText {
			if b < '0' || b > '7' {
				return 0, Err
			}
		}
		size, e := strconv.ParseUint(string(sizeText), 8, 64)
		if e != nil || size > workFileLimit {
			return 0, Err
		}
		start := position + 512
		end := start + int(size)
		next := start + int((size+511)/512)*512
		if end > len(raw) || next > len(raw) {
			return 0, Err
		}
		for _, b := range raw[end:next] {
			if b != 0 {
				return 0, Err
			}
		}
		switch h[156] {
		case 'x':
			if pax || position != 0 || size > 65536 || workPAXRecords(raw[start:end], expected) != nil {
				return 0, Err
			}
			pax = true
			position = next
		case '0':
			if next > len(raw)-1024 {
				return 0, Err
			}
			for _, b := range raw[next:] {
				if b != 0 {
					return 0, Err
				}
			}
			return int64(size), nil
		default:
			return 0, Err
		}
	}
}
func workPAXRecords(raw []byte, expected string) error {
	seen := map[string]bool{}
	for len(raw) > 0 {
		space := bytes.IndexByte(raw, ' ')
		if space < 1 || space > 6 {
			return Err
		}
		n, e := strconv.Atoi(string(raw[:space]))
		if e != nil || strconv.Itoa(n) != string(raw[:space]) || n <= space+3 || n > len(raw) || raw[n-1] != '\n' {
			return Err
		}
		record := raw[space+1 : n-1]
		equal := bytes.IndexByte(record, '=')
		if equal < 1 {
			return Err
		}
		key, value := string(record[:equal]), string(record[equal+1:])
		if seen[key] {
			return Err
		}
		seen[key] = true
		switch key {
		case "path":
			if value != expected || len(value) > 255 {
				return Err
			}
		case "mtime", "atime", "ctime":
			if len(value) == 0 || len(value) > 64 || bytes.ContainsAny([]byte(value), "\x00\r\n") {
				return Err
			}
		default:
			return Err
		}
		raw = raw[n:]
	}
	return nil
}
