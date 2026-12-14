package analyze

import (
	"debug/pe"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

type SearchOptions struct {
	Scripts []string `json:"scripts,omitempty" jsonschema:"strings: any of Hangul, Han, Kana or a Unicode script."`
	Unique  bool     `json:"unique,omitempty" jsonschema:"strings: keep first occurrence per decoded text."`
	Clean   bool     `json:"clean,omitempty" jsonschema:"strings: require letters or digits and suppress damaged runs."`
	Regex   bool     `json:"regex,omitempty" jsonschema:"Interpret pattern as a byte regex."`
	Offset  *int64   `json:"offset,omitempty"`
	RVA     string   `json:"rva,omitempty"`
	VA      string   `json:"va,omitempty"`
	Length  int      `json:"length,omitempty" jsonschema:"Bytes from start, up to 16 MiB."`
	Mapped  bool     `json:"mapped,omitempty" jsonschema:"Search a named PE section including its virtual tail."`
}
type searchWindow struct {
	data   []byte
	start  uint64
	mapped bool
}

func searchBytes(in AnalyzeInput) (searchWindow, error) {
	o := *in.SearchOptions
	var w searchWindow
	file, err := os.Open(in.FilePath)
	if err != nil {
		return w, err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return w, err
	}
	n := fi.Size()
	var image *pe.File
	if o.VA != "" || o.RVA != "" || in.Section != "" || o.Mapped {
		image, err = pe.NewFile(file)
		if err != nil {
			return w, err
		}
		defer image.Close()
		base := peImageBase(image)
		if o.Offset != nil {
			return w, fmt.Errorf("offset cannot be combined with a PE range")
		}
		if in.Section != "" {
			if o.VA != "" || o.RVA != "" {
				return w, fmt.Errorf("choose section or address")
			}
			sec := image.Section(in.Section)
			if sec == nil {
				return w, fmt.Errorf("unknown section %s", in.Section)
			}
			w.start = uint64(sec.Offset)
			n = int64(sec.Size)
			if o.Mapped {
				w.mapped = true
				w.start = base + uint64(sec.VirtualAddress)
				n = int64(max(sec.Size, sec.VirtualSize))
			}
		} else {
			if (o.VA == "") == (o.RVA == "") || o.Length <= 0 {
				return w, fmt.Errorf("supply section or one va/rva and length")
			}
			if o.VA != "" {
				w.start, err = parseHexAddr(o.VA)
			} else {
				var rel uint64
				rel, err = parseHexAddr(o.RVA)
				if rel > 0xffffffff {
					return w, fmt.Errorf("invalid rva")
				}
				w.start = base + rel
			}
			if err != nil {
				return w, err
			}
			w.mapped = true
			n = int64(o.Length)
		}
		if w.mapped && (w.start < base || w.start-base > 0xffffffff) {
			return w, fmt.Errorf("address outside PE")
		}
	} else if o.Offset != nil {
		if *o.Offset < 0 {
			return w, fmt.Errorf("negative offset")
		}
		n -= *o.Offset
		w.start = uint64(*o.Offset)
	}
	if o.Length != 0 {
		if int64(o.Length) > n {
			return w, fmt.Errorf("range exceeds search window")
		}
		n = int64(o.Length)
	}
	if n < 1 || n > 16<<20 {
		return w, fmt.Errorf("use a search range of 1 byte to 16 MiB")
	}
	if w.mapped {
		if w.start+uint64(n)-1 < w.start {
			return w, fmt.Errorf("address overflow")
		}
		w.data, err = peReadBytes(file, image, w.start-peImageBase(image), int(n))
	} else {
		w.data = make([]byte, n)
		_, err = file.ReadAt(w.data, int64(w.start))
	}
	return w, err
}

func byteMatches(pattern string, regex bool, data []byte, limit int) ([][]int, error) {
	if len(pattern) == 0 || len(pattern) > 1024 {
		return nil, fmt.Errorf("pattern requires 1-1024 bytes")
	}
	if !regex {
		b, m, err := parseHexPattern(pattern)
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			return nil, fmt.Errorf("empty pattern")
		}
		var hits [][]int
		for i := 0; i+len(b) <= len(data) && len(hits) < limit; i++ {
			if matchPattern(data[i:i+len(b)], b, m) {
				hits = append(hits, []int{i, i + len(b)})
			}
		}
		return hits, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	if re.NumSubexp() > 16 {
		return nil, fmt.Errorf("at most 16 capture groups")
	}
	// One rune per original byte keeps dot, classes and captures byte-oriented.
	var buf strings.Builder
	buf.Grow(len(data))
	for _, b := range data {
		buf.WriteRune(rune(b))
	}
	s := buf.String()
	hits := re.FindAllStringSubmatchIndex(s, limit)
	pos, off := 0, 0
	for _, hit := range hits {
		end := hit[1]
		for i, k := range hit {
			if k >= 0 {
				hit[i] = off + utf8.RuneCountInString(s[pos:k])
			}
		}
		off = hit[1]
		pos = end
	}
	return hits, nil
}

func scopedPattern(in AnalyzeInput) (string, error) {
	w, err := searchBytes(in)
	if err != nil {
		return "", err
	}
	matches, err := byteMatches(in.Pattern, in.SearchOptions.Regex, w.data, 4097)
	if err != nil {
		return "", err
	}
	mapper := tryPEMapper(in.FilePath)
	defer mapper.close()
	v := in.view
	v.native = true
	v.partial = len(matches) > 4096
	for _, m := range matches[:min(len(matches), 4096)] {
		if m[1]-m[0] > 32768 {
			return "", fmt.Errorf("match exceeds 32 KiB, narrow pattern")
		}
		row := resultRow{"length": m[1] - m[0], "bytes": hex.EncodeToString(w.data[m[0]:m[1]])}
		addr := w.start + uint64(m[0])
		if w.mapped {
			v.address(row, "", addr)
		} else {
			row["offset"] = addr
			if va, e := parseHexAddr(mapper.toVA(int(addr))); e == nil {
				v.address(row, "", va)
			}
		}
		if in.Section != "" {
			row["section"] = in.Section
		}
		if len(m) > 2 {
			caps := make([]any, len(m)/2-1)
			for i := 2; i < len(m); i += 2 {
				if m[i] >= 0 {
					caps[i/2-1] = resultRow{"relative": m[i] - m[0], "length": m[i+1] - m[i], "bytes": hex.EncodeToString(w.data[m[i]:m[i+1]])}
				}
			}
			row["captures"] = caps
		}
		v.add(row)
		if v.err != nil {
			return "", v.err
		}
	}
	return "", nil
}
