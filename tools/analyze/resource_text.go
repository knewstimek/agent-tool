package analyze

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

func identifyImage(in AnalyzeInput) error {
	f, err := os.Open(in.FilePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	_, _ = f.ReadAt(magic[:], 0)
	v := in.view
	v.native = true
	row := resultRow{"format": "unknown"}
	switch {
	case string(magic[:2]) == "MZ":
		in.PEOptions = []string{"overview"}
		return structuredPE(in)
	case string(magic[:]) == "\x7fELF":
		img, err := elf.NewFile(f)
		if err != nil {
			return err
		}
		row = resultRow{"format": "ELF", "machine": img.Machine.String(), "class": img.Class.String(), "sections": len(img.Sections)}
	default:
		if img, err := macho.NewFile(f); err == nil {
			row = resultRow{"format": "Mach-O", "machine": img.Cpu.String(), "sections": len(img.Sections)}
		} else if img, err := macho.NewFatFile(f); err == nil {
			row = resultRow{"format": "Mach-O", "architectures": len(img.Arches)}
		}
	}
	v.add(row)
	return v.err
}

type resReader struct {
	data []byte
	pos  int
	err  error
}

func (r *resReader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.data)-r.pos {
		r.err = fmt.Errorf("truncated resource at byte %d", r.pos)
		return nil
	}
	p := r.data[r.pos : r.pos+n]
	r.pos += n
	return p
}
func (r *resReader) word() int {
	p := r.take(2)
	if p == nil {
		return 0
	}
	return int(binary.LittleEndian.Uint16(p))
}
func (r *resReader) dword() uint32 {
	p := r.take(4)
	if p == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(p)
}
func (r *resReader) align() { r.take((-r.pos) & 3) }
func (r *resReader) label(ordinal bool) string {
	start := r.pos
	n := r.word()
	if n == 65535 && ordinal {
		r.word()
		return ""
	}
	for n != 0 && r.err == nil {
		n = r.word()
	}
	if r.err != nil {
		return ""
	}
	return decodeResourceText("utf16le", r.data[start:r.pos], r)
}
func decodeResourceText(enc string, data []byte, r *resReader) string {
	c, err := newBinaryCharset(enc)
	if err != nil {
		r.err = err
		return ""
	}
	v := c.decode(data, true)
	if strings.ContainsRune(v, utf8.RuneError) {
		r.err = fmt.Errorf("invalid %s text", enc)
	}
	return v
}

type resourceLabel struct{ key, value string }

func extractLabels(x resourceEntry, data []byte) ([]resourceLabel, error) {
	r := &resReader{data: data}
	var labels []resourceLabel
	add := func(key, value string) {
		if len(labels) >= 10000 {
			r.err = fmt.Errorf("too many resource strings")
			return
		}
		labels = append(labels, resourceLabel{key, value})
	}
	switch x.typeName {
	case "RT_STRING":
		block, err := strconv.Atoi(x.name)
		if err != nil || block < 1 || block > 65535 {
			return nil, fmt.Errorf("invalid string block")
		}
		for i := 0; i < 16; i++ {
			n := r.word()
			add(strconv.Itoa((block-1)*16+i), decodeResourceText("utf16le", r.take(2*n), r))
		}
	case "RT_DIALOG":
		extended := len(data) >= 4 && binary.LittleEndian.Uint32(data) == 0xffff0001
		var style uint32
		if extended {
			r.take(12)
			style = r.dword()
		} else {
			style = r.dword()
			r.take(4)
		}
		count := r.word()
		r.take(8)
		r.label(true)
		r.label(true)
		add("caption", r.label(false))
		if style&0x40 != 0 {
			r.take(2)
			if extended {
				r.take(4)
			}
			r.label(false)
		}
		for i := 0; i < count && r.err == nil; i++ {
			r.align()
			var id uint32
			if extended {
				r.take(20)
				id = r.dword()
			} else {
				r.take(16)
				id = uint32(r.word())
			}
			r.label(true)
			add(fmt.Sprintf("control/%d", id), r.label(true))
			n := r.word()
			if n > 0 {
				if !extended {
					n -= 2
				}
				r.take(n)
			}
		}
	case "RT_MENU":
		version := r.word()
		r.take(r.word())
		if version > 1 {
			return nil, fmt.Errorf("unknown menu version")
		}
		depth := 1
		for depth > 0 && r.err == nil {
			var id uint32
			var popup, last bool
			if version == 1 {
				r.align()
				r.take(8)
				id = r.dword()
				flags := r.word()
				popup = flags&1 != 0
				last = flags&128 != 0
			} else {
				flags := r.word()
				popup = flags&16 != 0
				last = flags&128 != 0
				if !popup {
					id = uint32(r.word())
				}
			}
			add(fmt.Sprintf("menu/%d", id), r.label(false))
			if last {
				depth--
			}
			if popup {
				depth++
				if version == 1 {
					r.align()
					r.take(4)
				}
			}
		}
	case "RT_MANIFEST":
		enc := "utf8"
		switch {
		case bytes.HasPrefix(data, []byte{255, 254}):
			enc = "utf16le"
			data = data[2:]
		case bytes.HasPrefix(data, []byte{254, 255}):
			enc = "utf16be"
			data = data[2:]
		case bytes.HasPrefix(data, []byte{60, 0}):
			enc = "utf16le"
		case bytes.HasPrefix(data, []byte{0, 60}):
			enc = "utf16be"
		default:
			data = bytes.TrimPrefix(data, []byte{239, 187, 191})
			if bytes.HasPrefix(data, []byte("<?xml")) {
				if end := bytes.Index(data, []byte("?>")); end >= 0 {
					if _, v, ok := strings.Cut(string(data[:end]), "encoding"); ok {
						v = strings.TrimLeft(v, " =\t\r\n")
						if len(v) > 1 {
							if j := strings.IndexByte(v[1:], v[0]); j >= 0 {
								enc = v[1 : 1+j]
							}
						}
					}
				}
			}
		}
		add("manifest", decodeResourceText(enc, data, r))
	case "RT_MESSAGETABLE":
		count := r.dword()
		if count > 10000 {
			return nil, fmt.Errorf("too many message blocks")
		}
		for i := uint32(0); i < count && r.err == nil; i++ {
			lo, hi, offset := r.dword(), r.dword(), r.dword()
			if hi < lo || hi-lo >= 10000 || uint64(offset) > uint64(len(data)) {
				return nil, fmt.Errorf("invalid message range")
			}
			p := &resReader{data: data, pos: int(offset)}
			for j := uint32(0); j <= hi-lo && p.err == nil && r.err == nil; j++ {
				n, flags := p.word(), p.word()
				body := p.take(n - 4)
				enc := "utf16le"
				if flags&1 == 0 {
					enc = resourceCodePage(x)
				}
				add(fmt.Sprint(lo+j), decodeResourceText(enc, body, p))
			}
			if p.err != nil {
				return nil, p.err
			}
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	return labels, nil
}

func resourceCodePage(x resourceEntry) string {
	cp := x.codepage
	if cp == 0 {
		lang, _ := strconv.Atoi(x.lang)
		cp = map[int]uint32{18: 949, 17: 932, 4: 936, 25: 1251, 30: 874, 42: 1258}[lang&1023]
		if lang == 1028 || lang == 3076 || lang == 5124 {
			cp = 950
		}
		if cp == 0 {
			cp = 1252
		}
	}
	switch cp {
	case 65001:
		return "utf8"
	case 936:
		return "gbk"
	case 932, 949, 950:
		return fmt.Sprintf("cp%d", cp)
	}
	return fmt.Sprintf("windows-%d", cp)
}

func sortedLabels(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s *peSnapshot) resourceText(entries []resourceEntry) {
	langs, types := map[string]bool{}, map[string]bool{}
	type item struct{ source, lang, id, value string }
	var items []item
	seen := map[string]bool{}
	failed := map[string]bool{}
	first := map[string]string{}
	missing := map[string]string{}
	locales := map[string]map[string]bool{}
	budget := 64 << 20
	for _, x := range entries {
		langs[x.lang] = true
		types[x.typeName] = true
		if !s.want["translations"] {
			continue
		}
		switch x.typeName {
		case "RT_STRING", "RT_MESSAGETABLE", "RT_MANIFEST", "RT_MENU", "RT_DIALOG":
		default:
			continue
		}
		if locales[x.typeName] == nil {
			locales[x.typeName] = map[string]bool{}
		}
		locales[x.typeName][x.lang] = true
		source := x.typeName + "/" + x.name
		key := source + "/" + x.lang
		if int(x.size) > budget {
			s.err = fmt.Errorf("text resources exceed 64 MiB")
			return
		}
		budget -= int(x.size)
		b, err := s.read(x.rva, x.size)
		var labels []resourceLabel
		if err == nil {
			labels, err = extractLabels(x, b)
		}
		if err != nil {
			failed[key] = true
			s.partial = true
			s.emit("translations", key+"/error", resultRow{"source": key, "language": x.lang, "status": "error", "error": err.Error()})
			continue
		}
		instances := map[string]int{}
		for _, label := range labels {
			k := label.key
			instances[k]++
			if instances[k] > 1 {
				k += fmt.Sprintf("#%d", instances[k])
			}
			if len(items) >= 100000 {
				s.err = fmt.Errorf("too many translated items")
				return
			}
			items = append(items, item{source, x.lang, k, label.value})
			seen[key+"/"+k] = true
			missing[source+"/"+k] = source
		}
	}
	languages := sortedLabels(langs)
	s.emit("overview", "image", resultRow{"format": "PE", "machine": s.f.Machine, "bits": map[bool]int{true: 64, false: 32}[s.wide], "managed": s.dirs[14].VirtualAddress != 0, "sections": len(s.f.Sections), "languages": languages, "resource_types": sortedLabels(types)})
	for _, x := range items {
		src := x.source + "/" + x.lang
		key := src + "/" + x.id
		r := resultRow{"source": src, "language": x.lang, "item": x.id, "value": x.value, "status": "present"}
		if x.value == "" {
			r["status"] = "empty"
		} else {
			k := x.lang + "\x00" + x.value
			if previous, ok := first[k]; ok {
				r["duplicate_of"] = previous
			} else {
				first[k] = key
			}
		}
		s.emit("translations", key, r)
	}
	budget = 100000
	for full, source := range missing {
		typ, _, _ := strings.Cut(source, "/")
		budget -= len(locales[typ])
		if budget < 0 {
			s.err = fmt.Errorf("translation comparison exceeds 100000 combinations")
			return
		}
		id := strings.TrimPrefix(full, source+"/")
		for lang := range locales[typ] {
			src := source + "/" + lang
			key := src + "/" + id
			if failed[src] || seen[key] {
				continue
			}
			s.emit("translations", key, resultRow{"source": src, "language": lang, "item": id, "status": "missing"})
		}
	}
}
