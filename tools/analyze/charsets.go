package analyze

import (
	"agent-tool/common"
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/transform"
)

type binaryCharset struct {
	name    string
	unit    int
	order   binary.ByteOrder
	decoder *encoding.Decoder
	buf     [16]byte
}

func newBinaryCharset(label string) (*binaryCharset, error) {
	name := strings.ToLower(strings.TrimSpace(label))
	c := &binaryCharset{name: name, unit: 1, order: binary.LittleEndian}
	switch strings.ReplaceAll(name, "-", "") {
	case "ascii", "utf8":
		return c, nil
	case "utf16be", "utf16le", "utf32le", "utf32be":
		c.unit = 2
		if strings.Contains(name, "32") {
			c.unit = 4
		}
		if strings.HasSuffix(name, "be") {
			c.order = binary.BigEndian
		}
		return c, nil
	case "windows874", "cp874":
		c.decoder = charmap.Windows874.NewDecoder()
		return c, nil
	case "cp949", "euckr", "uhc", "windows949", "shift_jis", "shiftjis", "cp932", "sjis", "eucjp", "gbk", "gb2312", "gb18030", "big5", "cp950", "windows1250", "windows1251", "windows1252", "windows1258", "iso88591", "latin1", "koi8r":
		if name == "eucjp" {
			name = "euc-jp"
		}
		enc, err := common.LookupCharset(name)
		if err == nil && enc != nil {
			c.decoder = enc.NewDecoder()
			return c, nil
		}
	}
	return nil, fmt.Errorf("unsupported encoding %q, see analyze/strings", label)
}
func (c *binaryCharset) next(b []byte) (string, int) {
	if len(b) < c.unit {
		return "�", len(b)
	}
	if c.unit == 4 {
		r := rune(c.order.Uint32(b))
		return string(r), 4
	}
	if c.unit == 2 {
		r := rune(c.order.Uint16(b))
		if utf16.IsSurrogate(r) {
			if r <= 0xdbff && len(b) >= 4 {
				second := rune(c.order.Uint16(b[2:]))
				if second >= 0xdc00 && second <= 0xdfff {
					return string(utf16.DecodeRune(r, second)), 4
				}
			}
			return "�", 2
		}
		return string(r), 2
	}
	if b[0] < 128 {
		return string(b[0]), 1
	}
	if c.name == "ascii" {
		return "�", 1
	}
	if c.decoder == nil {
		r, n := utf8.DecodeRune(b)
		return string(r), n
	}
	for n := 1; n <= min(4, len(b)); n++ {
		written, used, err := c.decoder.Transform(c.buf[:], b[:n], false)
		if err == transform.ErrShortSrc {
			continue
		}
		if err == nil && used == n && written > 0 {
			return string(c.buf[:written]), used
		}
		break
	}
	return "�", 1
}
func (c *binaryCharset) decode(data []byte, nul bool) string {
	var out strings.Builder
	for len(data) > 0 {
		s, n := c.next(data)
		if nul && s == "\x00" {
			break
		}
		out.WriteString(s)
		data = data[n:]
	}
	return out.String()
}
func extendedStrings(label string, o *SearchOptions) bool {
	if o != nil && (len(o.Scripts) > 0 || o.Clean || o.Unique) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "", "ascii", "utf8", "utf-8", "utf16le":
		return false
	}
	return true
}

type textCandidate struct {
	pos, size int
	value     string
	enc       []string
}

func scanCharsets(in AnalyzeInput, w searchWindow, data []byte, label string, minLen, limit int, pattern *regexp.Regexp) (string, error) {
	var opts SearchOptions
	if in.SearchOptions != nil {
		opts = *in.SearchOptions
	}
	var scripts []*unicode.RangeTable
	for _, script := range opts.Scripts {
		if strings.EqualFold(script, "Kana") {
			scripts = append(scripts, unicode.Hiragana, unicode.Katakana)
			continue
		}
		var table *unicode.RangeTable
		for name, t := range unicode.Scripts {
			if strings.EqualFold(name, script) {
				table = t
				break
			}
		}
		if table == nil {
			return "", fmt.Errorf("unknown script %q", script)
		}
		scripts = append(scripts, table)
	}
	labels := strings.Split(label, ",")
	if len(labels) > 16 {
		return "", fmt.Errorf("at most 16 encodings")
	}
	type hitKey struct {
		pos, n int
		text   string
	}
	hits := map[hitKey]*textCandidate{}
	var ordered []*textCandidate
	partial := false
	remaining := maxViewBytes
	for _, name := range labels {
		c, err := newBinaryCharset(name)
		if err != nil {
			return "", err
		}
		found := 0
		for pos := 0; pos < len(data); {
			start := pos
			var text strings.Builder
			end := pos
			letters, hasScript, damaged := false, len(scripts) == 0, false
			for pos < len(data) {
				part, n := c.next(data[pos:])
				r, _ := utf8.DecodeRuneInString(part)
				if r == utf8.RuneError || !unicode.IsPrint(r) {
					damaged = r == utf8.RuneError
					pos += n
					break
				}
				text.WriteString(part)
				if !hasScript && unicode.In(r, scripts...) {
					hasScript = true
				}
				letters = letters || unicode.IsLetter(r) || unicode.IsDigit(r)
				pos += n
				end = pos
				if text.Len() > maxViewBytes {
					return "", fmt.Errorf("string too large, narrow search window")
				}
			}
			value := text.String()
			if !hasScript || opts.Clean && (!letters || damaged) || utf8.RuneCountInString(value) < minLen || pattern != nil && !pattern.MatchString(value) {
				continue
			}
			key := hitKey{start, end - start, value}
			if x := hits[key]; x != nil {
				x.enc = append(x.enc, c.name)
				continue
			}
			if found >= limit {
				partial = true
				break
			}
			remaining -= len(value) + 128
			if remaining < 0 {
				return "", fmt.Errorf("candidate text exceeds 8 MiB, narrow search window")
			}
			x := &textCandidate{pos: start, size: end - start, value: value, enc: []string{c.name}}
			hits[key] = x
			ordered = append(ordered, x)
			found++
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].pos < ordered[j].pos })
	mapper := tryPEMapper(in.FilePath)
	defer mapper.close()
	v := in.view
	if v != nil {
		v.native = true
	}
	var out strings.Builder
	seen := map[string]bool{}
	n := 0
	for _, x := range ordered {
		if opts.Unique && seen[x.value] {
			continue
		}
		seen[x.value] = true
		if n >= limit {
			partial = true
			break
		}
		n++
		addr := w.start + uint64(x.pos)
		if v == nil {
			fmt.Fprintf(&out, "%#x [%s] %s\n", addr, strings.Join(x.enc, ","), x.value)
			if out.Len() > in.MaxOutputChars {
				return "", fmt.Errorf("use JSON paging")
			}
			continue
		}
		row := resultRow{"encoding": x.enc[0], "candidates": x.enc, "estimated": len(labels) > 1, "evidence": "printable run", "chars": utf8.RuneCountInString(x.value), "byte_length": x.size}
		if len(scripts) > 0 {
			row["evidence"] = "printable run with requested script"
		}
		if w.mapped {
			v.address(row, "", addr)
		} else {
			row["offset"] = addr
			if va, err := parseHexAddr(mapper.toVA(int(addr))); err == nil {
				v.address(row, "", va)
			}
		}
		v.addText(row, "value", x.value)
		if v.err != nil {
			return "", v.err
		}
	}
	if v != nil {
		v.partial = partial
	} else if partial {
		out.WriteString("[partial]\n")
	}
	return out.String(), nil
}
