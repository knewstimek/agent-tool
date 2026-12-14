package analyze

import (
	"crypto/sha256"
	"crypto/x509"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
)

var peTables = []string{"overview", "translations", "dos", "coff", "optional", "sections", "directories", "imports", "delay", "iat", "exports", "exceptions", "relocations", "tls", "debug", "load_config", "certificates", "resources", "validation", "clr"}
var directoryNames = []string{"exports", "imports", "resources", "exceptions", "certificates", "relocations", "debug", "architecture", "global_ptr", "tls", "load_config", "bound_import", "iat", "delay", "clr", "reserved"}

type peSnapshot struct {
	f       *pe.File
	file    *os.File
	size    int64
	headers uint32
	image   uint32
	dirs    [16]pe.DataDirectory
	wide    bool
	base    uint64
	want    map[string]bool
	rows    map[string]resultRow
	order   []string
	used    int
	err     error
	partial bool
}

func (s *peSnapshot) emit(table, key string, r resultRow) {
	if !s.want[table] || s.err != nil {
		return
	}
	id := table + "/" + key
	if _, ok := s.rows[id]; ok {
		s.err = fmt.Errorf("duplicate %s key %s", table, key)
		return
	}
	r["table"] = table
	r["key"] = key
	b, _ := json.Marshal(r)
	s.used += len(b) + 128
	if s.used > 32<<20 {
		s.err = fmt.Errorf("PE tables exceed 32 MiB, select fewer tables")
		return
	}
	s.order = append(s.order, id)
	s.rows[id] = r
}
func (s *peSnapshot) issue(key string, err error) {
	s.partial = true
	if !s.want["validation"] {
		s.want["validation"] = true
	}
	s.emit("validation", key, resultRow{"error": err.Error()})
}
func (s *peSnapshot) offset(rva, size uint32) (int64, error) {
	end := uint64(rva) + uint64(size)
	if end <= uint64(s.headers) && end <= uint64(s.size) {
		return int64(rva), nil
	}
	for _, sec := range s.f.Sections {
		if rva < sec.VirtualAddress || sec.Offset == 0 {
			continue
		}
		delta := uint64(rva - sec.VirtualAddress)
		if delta+uint64(size) <= uint64(sec.Size) && uint64(sec.Offset)+delta+uint64(size) <= uint64(s.size) {
			return int64(sec.Offset) + int64(delta), nil
		}
	}
	return 0, fmt.Errorf("unmapped or truncated RVA %#x size %#x", rva, size)
}
func (s *peSnapshot) raw(off int64, n uint32) ([]byte, error) {
	if n > 32<<20 || off < 0 || off+int64(n) > s.size {
		return nil, fmt.Errorf("range outside file or exceeds 32 MiB")
	}
	b := make([]byte, n)
	_, err := s.file.ReadAt(b, off)
	return b, err
}
func (s *peSnapshot) read(rva, n uint32) ([]byte, error) {
	off, err := s.offset(rva, n)
	if err != nil {
		return nil, err
	}
	return s.raw(off, n)
}
func (s *peSnapshot) header(name string, h any) {
	v := reflect.Indirect(reflect.ValueOf(h))
	for i := 0; i < v.NumField(); i++ {
		field := v.Type().Field(i).Name
		if field == "DataDirectory" {
			continue
		}
		val := v.Field(i).Interface()
		if v.Field(i).Kind() == reflect.Uint64 {
			val = fmt.Sprint(val)
		}
		s.emit(name, field, resultRow{"value": val})
	}
}
func (s *peSnapshot) inventory() error {
	le := binary.LittleEndian
	switch o := s.f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		s.headers = o.SizeOfHeaders
		s.image = o.SizeOfImage
		s.wide = true
		s.dirs = o.DataDirectory
	case *pe.OptionalHeader32:
		s.headers = o.SizeOfHeaders
		s.image = o.SizeOfImage
		s.dirs = o.DataDirectory
	default:
		return fmt.Errorf("PE optional header required")
	}
	s.base = peImageBase(s.f)
	dos, err := s.raw(0, 64)
	if err != nil || string(dos[:2]) != "MZ" {
		return fmt.Errorf("missing DOS header")
	}
	for i, k := range strings.Fields("magic cblp cp crlc cparhdr minalloc maxalloc ss sp csum ip cs lfarlc ovno res0 res1 res2 res3 oemid oeminfo res2_0 res2_1 res2_2 res2_3 res2_4 res2_5 res2_6 res2_7 res2_8 res2_9") {
		s.emit("dos", "e_"+k, resultRow{"value": le.Uint16(dos[i*2:])})
	}
	s.emit("dos", "e_lfanew", resultRow{"value": le.Uint32(dos[60:])})
	s.header("coff", s.f.FileHeader)
	s.header("optional", s.f.OptionalHeader)
	check := s.want["validation"]
	headerEnd := uint64(le.Uint32(dos[60:])) + 24 + uint64(s.f.SizeOfOptionalHeader) + uint64(s.f.NumberOfSections)*40
	if check && (uint64(s.headers) < headerEnd || int64(s.headers) > s.size || s.image < s.headers) {
		s.issue("headers", fmt.Errorf("inconsistent header or image size"))
	}
	if check {
		for _, raw := range []bool{true, false} {
			type span struct {
				start, end uint64
				name       string
			}
			var spans []span
			for _, sec := range s.f.Sections {
				start, size := sec.VirtualAddress, max(sec.VirtualSize, sec.Size)
				if raw {
					start, size = sec.Offset, sec.Size
				}
				if size > 0 {
					spans = append(spans, span{uint64(start), uint64(start) + uint64(size), sec.Name})
				}
			}
			sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
			end := uint64(s.headers)
			for i, x := range spans {
				if x.start < end {
					s.issue(fmt.Sprintf("overlap/raw=%t/%d", raw, i), fmt.Errorf("%s overlaps headers or another section", x.name))
				}
				end = max(end, x.end)
			}
		}
	}
	counts := map[string]int{}
	for _, sec := range s.f.Sections {
		key := sec.Name
		counts[key]++
		if counts[key] > 1 {
			key += fmt.Sprintf("#%d", counts[key])
		}
		s.emit("sections", key, resultRow{"rva_start": sec.VirtualAddress, "virtual_size": sec.VirtualSize, "raw_offset": sec.Offset, "raw_size": sec.Size, "characteristics": sec.Characteristics, "relocations": sec.NumberOfRelocations, "lines": sec.NumberOfLineNumbers, "line_offset": sec.PointerToLineNumbers, "relocation_offset": sec.PointerToRelocations})
		if check && (int64(sec.Offset)+int64(sec.Size) > s.size || uint64(sec.VirtualAddress)+uint64(sec.VirtualSize) > uint64(s.image)) {
			s.issue("section/"+key, fmt.Errorf("section exceeds file or image"))
		}
	}
	if s.want["overview"] && s.dirs[2].VirtualAddress == 0 {
		s.resourceText(nil)
	}
	for i, d := range s.dirs {
		selected := s.want[directoryNames[i]] || i == 2 && (s.want["translations"] || s.want["overview"])
		key := directoryNames[i]
		r := resultRow{"index": i, "size": d.Size, "present": d.VirtualAddress != 0}
		if i == 4 {
			r["offset"] = d.VirtualAddress
		} else {
			r["directory_rva"] = d.VirtualAddress
		}
		s.emit("directories", key, r)
		if d.VirtualAddress == 0 && d.Size == 0 {
			continue
		}
		if !selected && !check && !(s.want["iat"] && (i == 1 || i == 13)) {
			continue
		}
		if d.VirtualAddress == 0 || d.Size == 0 && i != 8 {
			s.issue(key, fmt.Errorf("inconsistent directory address and size"))
			continue
		}
		var off int64
		if i == 4 {
			off = int64(d.VirtualAddress)
			if off+int64(d.Size) > s.size {
				err = fmt.Errorf("certificate table outside file")
			}
		} else {
			off, err = s.offset(d.VirtualAddress, d.Size)
		}
		if err != nil {
			s.issue(key, err)
			err = nil
			continue
		}
		if required := map[int]uint32{0: 40, 1: 20, 2: 16, 6: 28, 10: 4, 13: 32, 14: 72}[i]; d.Size < required {
			s.issue(key, fmt.Errorf("directory is shorter than %d bytes", required))
			continue
		}
		if selected && i != 0 && i != 1 && i != 12 && i != 13 {
			data, e := s.raw(off, d.Size)
			if e == nil {
				e = s.directory(i, data)
			}
			if e != nil {
				s.issue(key, e)
			}
		}
	}
	if s.want["clr"] && s.dirs[14].VirtualAddress == 0 {
		s.emit("clr", "image", resultRow{"managed": false})
	}
	if s.want["imports"] || s.want["delay"] || s.want["iat"] {
		for va, imp := range peImports(s.f, s.base, "") {
			key := fmt.Sprintf("%#x", va-s.base)
			table := "imports"
			if imp.delay {
				table = "delay"
			}
			r := resultRow{"dll": imp.dll, "name": imp.display(), "ordinal": imp.ordinal, "delay": imp.delay, "slot_va": fmt.Sprintf("%#x", va), "slot_rva": key}
			s.emit(table, key, r)
			if s.want["iat"] {
				copyRow := resultRow{}
				for k, v := range r {
					copyRow[k] = v
				}
				s.emit("iat", key, copyRow)
			}
		}
	}
	if s.want["exports"] {
		for _, x := range parseExports(s.f) {
			r := resultRow{"name": x.displayName(), "ordinal": x.ordinal, "target_rva": x.rva, "forwarder": x.forwarder}
			if x.forwarder {
				r["forwarded_to"] = readPEString(s.f, x.rva)
			}
			s.emit("exports", fmt.Sprint(x.ordinal), r)
		}
	}
	if check && !s.partial {
		s.emit("validation", "ranges", resultRow{"status": "ok"})
	}
	sort.Strings(s.order)
	return s.err
}

func collectPE(path string, tables []string) (*peSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	image, err := pe.NewFile(f)
	if err != nil {
		return nil, err
	}
	defer image.Close()
	s := &peSnapshot{f: image, file: f, size: fi.Size(), want: map[string]bool{}, rows: map[string]resultRow{}}
	if len(tables) == 0 {
		return nil, fmt.Errorf("choose pe_options tables or all")
	}
	for _, t := range tables {
		for _, k := range peTables {
			if k == t || t == "all" {
				s.want[k] = true
			}
		}
		if t != "all" && !s.want[t] {
			return nil, fmt.Errorf("unknown PE table %q", t)
		}
	}
	return s, s.inventory()
}
func structuredPE(in AnalyzeInput) error {
	a, err := collectPE(in.FilePath, in.PEOptions)
	if err != nil {
		return err
	}
	v := in.view
	v.native = true
	v.partial = a.partial
	if v.op == "pe_info" || v.op == "identify" {
		for _, key := range a.order {
			row := a.rows[key]
			var rva uint32
			switch row["table"] {
			case "sections":
				rva, _ = row["rva_start"].(uint32)
			case "directories":
				rva, _ = row["directory_rva"].(uint32)
			case "imports", "delay", "iat":
				va, _ := parseHexAddr(row["slot_va"].(string))
				v.address(row, "", va)
			case "exports":
				rva, _ = row["target_rva"].(uint32)
			case "exceptions":
				rva, _ = row["begin_rva"].(uint32)
			case "resources":
				rva, _ = row["data_rva"].(uint32)
			}
			if rva != 0 && a.base+uint64(rva) >= a.base {
				v.address(row, "", a.base+uint64(rva))
			}
			v.add(row)
		}
		return v.err
	}
	b, err := collectPE(in.FilePathB, in.PEOptions)
	if err != nil {
		return err
	}
	v.partial = v.partial || b.partial
	keys := a.order
	for _, k := range b.order {
		if a.rows[k] == nil {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		x, y := a.rows[k], b.rows[k]
		if strings.HasPrefix(k, "translations/") {
			if x["status"] == "missing" {
				x = nil
			}
			if y["status"] == "missing" {
				y = nil
			}
			delete(x, "duplicate_of")
			delete(y, "duplicate_of")
		}
		if reflect.DeepEqual(x, y) {
			continue
		}
		change := "changed"
		if x == nil {
			change = "added"
		} else if y == nil {
			change = "removed"
		}
		table, key, _ := strings.Cut(k, "/")
		v.add(resultRow{"table": table, "key": key, "change": change, "before": x, "after": y})
	}
	return v.err
}

func (s *peSnapshot) directory(i int, b []byte) error {
	table := directoryNames[i]
	le := binary.LittleEndian
	short := fmt.Errorf("malformed or truncated %s", table)
	word := 4
	if s.wide {
		word = 8
	}
	ptr := func(p []byte) uint64 {
		if s.wide {
			return le.Uint64(p)
		}
		return uint64(le.Uint32(p))
	}
	switch i {
	case 2:
		if len(b) < 16 {
			return short
		}
		total := 0
		entries, err := parseResourceDir(b, 0, 0, &total)
		if err != nil {
			return err
		}
		if len(entries) == 0 && le.Uint32(b[12:]) != 0 {
			return short
		}
		s.resourceText(entries)
		if !s.want["resources"] {
			return s.err
		}
		bytesLeft := 64 << 20
		for _, x := range entries {
			if int(x.size) > bytesLeft {
				return fmt.Errorf("resource data exceeds 64 MiB")
			}
			bytesLeft -= int(x.size)
			data, err := s.read(x.rva, x.size)
			if err != nil {
				return err
			}
			row := resultRow{"type": x.typeName, "name": x.name, "language": x.lang, "size": x.size, "codepage": x.codepage, "data_rva": x.rva, "sha256": fmt.Sprintf("%x", sha256.Sum256(data))}
			if x.typeName == "RT_VERSION" {
				row["version"] = extractVersionInfo(data, 0, 0)
			}
			s.emit(table, strings.Join([]string{x.typeName, x.name, x.lang}, "/"), row)
		}
	case 3:
		step := 12
		if s.f.Machine == pe.IMAGE_FILE_MACHINE_ARM64 || s.f.Machine == pe.IMAGE_FILE_MACHINE_ARMNT {
			step = 8
		}
		if len(b)%step != 0 {
			return short
		}
		for j := 0; j < len(b) && s.err == nil; j += step {
			row := resultRow{"begin_rva": le.Uint32(b[j:]), "unwind": le.Uint32(b[j+step-4:])}
			if step == 12 {
				row["end_rva"] = le.Uint32(b[j+4:])
			}
			s.emit(table, fmt.Sprintf("%08x", j/step), row)
		}
	case 4:
		for j := 0; j < len(b) && s.err == nil; {
			if len(b)-j < 8 {
				return short
			}
			n := int(le.Uint32(b[j:]))
			if n < 8 || n > len(b)-j {
				return short
			}
			payload := b[j+8 : j+n]
			kind := le.Uint16(b[j+6:])
			r := resultRow{"offset": uint64(s.dirs[i].VirtualAddress) + uint64(j), "length": n, "revision": le.Uint16(b[j+4:]), "certificate_type": kind, "sha256": fmt.Sprintf("%x", sha256.Sum256(payload)), "verification": "not performed"}
			if kind == 2 {
				var info struct {
					OID     asn1.ObjectIdentifier
					Content asn1.RawValue
				}
				if _, err := asn1.Unmarshal(payload, &info); err != nil {
					r["parse_error"] = err.Error()
					s.partial = true
				} else {
					r["content_oid"] = info.OID.String()
					var signed struct {
						Version      int
						Algorithms   asn1.RawValue
						Content      asn1.RawValue
						Certificates asn1.RawValue `asn1:"optional,tag:0"`
					}
					if _, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil {
						r["parse_error"] = err.Error()
						s.partial = true
					} else {
						r["signed_data_version"] = signed.Version
						certs, err := x509.ParseCertificates(signed.Certificates.Bytes)
						if err != nil {
							r["parse_error"] = err.Error()
							s.partial = true
						} else {
							var subjects []string
							for _, c := range certs {
								subjects = append(subjects, c.Subject.String())
							}
							r["certificate_subjects"] = subjects
						}
					}
				}
			}
			s.emit(table, fmt.Sprint(j), r)
			j += (n + 7) &^ 7
		}
	case 5:
		for len(b) > 0 && s.err == nil {
			if len(b) < 8 {
				return short
			}
			page, n := le.Uint32(b), int(le.Uint32(b[4:]))
			if n < 8 || n > len(b) || n%2 != 0 {
				return short
			}
			for j := 8; j < n && s.err == nil; j += 2 {
				v := le.Uint16(b[j:])
				if v>>12 == 0 {
					continue
				}
				s.emit(table, fmt.Sprintf("%08x/%d", page, j/2-4), resultRow{"page_rva": page, "type": v >> 12, "target_rva": uint64(page) + uint64(v&4095)})
			}
			b = b[n:]
		}
	case 6:
		if len(b)%28 != 0 {
			return short
		}
		for j := 0; j < len(b) && s.err == nil; j += 28 {
			p := b[j:]
			kind, n, off := le.Uint32(p[12:]), le.Uint32(p[16:]), le.Uint32(p[24:])
			row := resultRow{"type": kind, "size": n, "offset": off, "data_rva": le.Uint32(p[20:]), "timestamp": le.Uint32(p[4:]), "major": le.Uint16(p[8:]), "minor": le.Uint16(p[10:])}
			if kind == 2 {
				data, err := s.raw(int64(off), min(n, 4096))
				if err != nil || len(data) < 4 {
					return short
				}
				row["signature"] = string(data[:4])
				if string(data[:4]) == "RSDS" {
					if len(data) < 24 {
						return short
					}
					row["guid"] = fmt.Sprintf("%08x-%04x-%04x-%x-%x", le.Uint32(data[4:]), le.Uint16(data[8:]), le.Uint16(data[10:]), data[12:14], data[14:20])
					row["age"] = le.Uint32(data[20:])
					row["pdb"] = strings.SplitN(string(data[24:]), "\x00", 2)[0]
				} else if string(data[:4]) == "NB10" && len(data) >= 16 {
					row["age"] = le.Uint32(data[12:])
					row["pdb"] = strings.SplitN(string(data[16:]), "\x00", 2)[0]
				}
			}
			s.emit(table, fmt.Sprint(j/28), row)
		}
	case 9:
		if len(b) < 4*word+8 {
			return short
		}
		row := resultRow{"zero_fill": le.Uint32(b[4*word:]), "characteristics": le.Uint32(b[4*word+4:])}
		for j, key := range []string{"start_va", "end_va", "index_va", "callbacks_va"} {
			row[key] = fmt.Sprintf("%#x", ptr(b[j*word:]))
		}
		s.emit(table, "header", row)
		va := ptr(b[3*word:])
		if va != 0 {
			for j := 0; j < 4096; j++ {
				if va < s.base || va-s.base > 0xffffffff {
					return short
				}
				p, err := s.read(uint32(va-s.base), uint32(word))
				if err != nil {
					return err
				}
				if ptr(p) == 0 {
					return nil
				}
				s.emit(table, fmt.Sprintf("callback/%d", j), resultRow{"callback_va": fmt.Sprintf("%#x", ptr(p))})
				va += uint64(word)
			}
			return fmt.Errorf("TLS callback list exceeds 4096")
		}
	case 10:
		if len(b) < 4 {
			return short
		}
		size := int(le.Uint32(b))
		if size < 4 || size > len(b) {
			return short
		}
		b = b[:size]
		row := resultRow{"size": size}
		if size >= 20 {
			row["timestamp"] = le.Uint32(b[4:])
			row["major"] = le.Uint16(b[8:])
			row["minor"] = le.Uint16(b[10:])
			row["global_flags_clear"] = le.Uint32(b[12:])
			row["global_flags_set"] = le.Uint32(b[16:])
		}
		at := 60
		if s.wide {
			at = 88
		}
		for _, key := range []string{"security_cookie", "seh_table", "seh_count", "guard_check", "guard_dispatch", "guard_table", "guard_count"} {
			if at+word <= size {
				row[key] = fmt.Sprintf("%#x", ptr(b[at:]))
			}
			at += word
		}
		if at+4 <= size {
			row["guard_flags"] = le.Uint32(b[at:])
		}
		s.emit(table, "header", row)
	case 14:
		return s.clr(b)
	}
	return nil
}
