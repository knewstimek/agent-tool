package analyze

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

func (s *peSnapshot) clr(b []byte) error {
	le := binary.LittleEndian
	invalid := fmt.Errorf("invalid CLR header or metadata streams")
	if len(b) < 72 || le.Uint32(b) < 72 {
		return invalid
	}
	rva, size := le.Uint32(b[8:]), le.Uint32(b[12:])
	header := resultRow{"managed": true, "major": le.Uint16(b[4:]), "minor": le.Uint16(b[6:]), "metadata_rva": rva, "metadata_size": size, "flags": le.Uint32(b[16:]), "entry": le.Uint32(b[20:])}
	for j, k := range []string{"resources", "strong_name", "code_manager", "vtable_fixups", "export_jumps", "native_header"} {
		header[k+"_rva"] = le.Uint32(b[24+j*8:])
		header[k+"_size"] = le.Uint32(b[28+j*8:])
	}
	s.emit("clr", "image", header)
	data, err := s.read(rva, size)
	if err != nil {
		return err
	}
	if len(data) < 20 || string(data[:4]) != "BSJB" {
		return invalid
	}
	n := int(le.Uint32(data[12:]))
	if n < 0 || n > len(data)-20 || n > 4096 {
		return invalid
	}
	pos := 16 + ((n + 3) &^ 3)
	if pos+4 > len(data) {
		return invalid
	}
	s.emit("clr", "runtime", resultRow{"version": strings.TrimRight(string(data[16:16+n]), "\x00")})
	streams := int(le.Uint16(data[pos+2:]))
	pos += 4
	var tables, heap []byte
	for j := 0; j < streams; j++ {
		if pos+9 > len(data) {
			return invalid
		}
		off, sz := int(le.Uint32(data[pos:])), int(le.Uint32(data[pos+4:]))
		pos += 8
		end := bytes.IndexByte(data[pos:min(len(data), pos+32)], 0)
		if end < 0 || off < 0 || sz < 0 || off > len(data)-sz {
			return invalid
		}
		name := string(data[pos : pos+end])
		pos += (end + 4) &^ 3
		s.emit("clr", "stream/"+name, resultRow{"stream": name, "relative": off, "size": sz})
		switch name {
		case "#~", "#-":
			tables = data[off : off+sz]
		case "#Strings":
			heap = data[off : off+sz]
		}
	}
	if len(tables) < 24 || len(heap) == 0 {
		return invalid
	}
	return s.clrTables(tables, heap)
}

func (s *peSnapshot) clrTables(t, heap []byte) error {
	le := binary.LittleEndian
	bad := fmt.Errorf("truncated CLR table or invalid string index")
	var counts [64]uint32
	valid := le.Uint64(t[8:])
	pos := 24
	for i := range counts {
		if valid&(uint64(1)<<i) == 0 {
			continue
		}
		if pos+4 > len(t) {
			return bad
		}
		counts[i] = le.Uint32(t[pos:])
		pos += 4
	}
	if t[6]&64 != 0 {
		pos += 4
	}
	idx := func(bits uint, ids ...int) int {
		for _, id := range ids {
			if counts[id] >= 1<<(16-bits) {
				return 4
			}
		}
		return 2
	}
	heapSize := func(flag byte) int {
		if t[6]&flag != 0 {
			return 4
		}
		return 2
	}
	str, guid, blob := heapSize(1), heapSize(2), heapSize(4)
	td := idx(2, 2, 1, 27)
	resolution := idx(2, 0, 26, 35, 1)
	parent := idx(3, 2, 1, 26, 6, 27)
	custom := idx(5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)
	// Row sizes in ECMA-335 table ID order through AssemblyRef.
	widths := []int{
		2 + str + 3*guid, resolution + 2*str, 4 + 2*str + td + idx(0, 4) + idx(0, 6), idx(0, 4),
		2 + str + blob, idx(0, 6), 8 + str + blob + idx(0, 8), idx(0, 8),
		4 + str, idx(0, 2) + td, parent + str + blob, 2 + idx(2, 4, 8, 23) + blob,
		custom + idx(3, 6, 10) + blob, idx(1, 4, 8) + blob, 2 + idx(2, 2, 6, 32) + blob, 6 + idx(0, 2),
		4 + idx(0, 4), blob, idx(0, 2) + idx(0, 20), idx(0, 20),
		2 + str + td, idx(0, 2) + idx(0, 23), idx(0, 23), 2 + str + blob,
		2 + idx(0, 6) + idx(1, 20, 23), idx(0, 2) + 2*idx(1, 6, 10), str, blob,
		2 + idx(1, 4, 6) + str + idx(0, 26), 4 + idx(0, 4), 8, 4,
		16 + blob + 2*str, 4, 12, 12 + 2*blob + 2*str,
	}
	get := func(b []byte) (string, error) {
		off := uint32(le.Uint16(b))
		if str == 4 {
			off = le.Uint32(b)
		}
		if uint64(off) >= uint64(len(heap)) {
			return "", bad
		}
		tail := heap[off:]
		end := bytes.IndexByte(tail[:min(len(tail), 4096)], 0)
		if end < 0 {
			return "", bad
		}
		return string(tail[:end]), nil
	}
	for id, w := range widths {
		if pos > len(t) || uint64(counts[id])*uint64(w) > uint64(len(t)-pos) {
			return bad
		}
		kind := ""
		at := 0
		switch id {
		case 1:
			kind = "type_ref"
			at = resolution
		case 2:
			kind = "type"
			at = 4
		case 32:
			kind = "assembly"
			at = 16 + blob
		case 35:
			kind = "reference"
			at = 12 + blob
		}
		if kind != "" {
			for i := 0; i < int(counts[id]) && s.err == nil; i++ {
				raw := t[pos+i*w : pos+(i+1)*w]
				name, err := get(raw[at:])
				if err != nil {
					return err
				}
				other, err := get(raw[at+str:])
				if err != nil {
					return err
				}
				r := resultRow{"kind": kind, "name": name}
				if id <= 2 {
					r["namespace"] = other
				} else {
					p := raw
					if id == 32 {
						p = p[4:]
					}
					r["culture"] = other
					r["version"] = fmt.Sprintf("%d.%d.%d.%d", le.Uint16(p), le.Uint16(p[2:]), le.Uint16(p[4:]), le.Uint16(p[6:]))
				}
				s.emit("clr", fmt.Sprintf("%s/%08d", kind, i+1), r)
			}
		}
		pos += int(counts[id]) * w
	}
	return s.err
}
