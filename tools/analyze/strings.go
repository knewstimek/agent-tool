package analyze

import (
	"agent-tool/common"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// peVAMapper provides file-offset-to-VA conversion for PE files.
// nil means no PE mapping (non-PE file or parse failure).
type peVAMapper struct {
	file      *pe.File
	imageBase uint64
}

// toVA converts a file offset to a VA string. Returns "" if unmappable.
func (m *peVAMapper) toVA(fileOff int) string {
	if m == nil || fileOff < 0 || uint64(fileOff) > 0xffffffff {
		return ""
	}
	rva, ok := fileOffsetToRVA(m.file, uint32(fileOff))
	if !ok {
		return ""
	}
	return fmt.Sprintf("0x%x", m.imageBase+uint64(rva))
}

// tryPEMapper attempts to open the file as PE and create a VA mapper.
func tryPEMapper(filePath string) *peVAMapper {
	f, err := pe.Open(filePath)
	if err != nil {
		return nil
	}
	ib := peImageBase(f)
	if ib == 0 {
		f.Close()
		return nil
	}
	return &peVAMapper{file: f, imageBase: ib}
}

func (m *peVAMapper) close() {
	if m != nil && m.file != nil {
		m.file.Close()
	}
}

const (
	defaultMinLength  = 4
	defaultMaxResults = 500
	maxMaxResults     = 2000
)

// opStrings extracts printable strings from a binary file.
// Supports ASCII (0x20-0x7E) and UTF-8 modes.
func opStrings(input AnalyzeInput) (string, error) {
	var pattern *regexp.Regexp
	if input.Pattern != "" {
		if len(input.Pattern) > 512 {
			return "", fmt.Errorf("strings pattern exceeds 512 bytes")
		}
		var err error
		pattern, err = regexp.Compile(input.Pattern)
		if err != nil {
			return "", fmt.Errorf("invalid strings pattern: %w", err)
		}
	}
	var w searchWindow
	var data []byte
	var err error
	if input.SearchOptions != nil {
		w, err = searchBytes(input)
		if err != nil {
			return "", err
		}
		data = w.data
	} else {
		maxSize := int64(common.GetMaxFileSize())
		if fi, err := os.Stat(input.FilePath); err == nil && fi.Size() > maxSize {
			return "", fmt.Errorf("file too large for strings: %d bytes (max %d MB, change with set_config max_file_size_mb)",
				fi.Size(), maxSize/(1024*1024))
		}
		data, err = os.ReadFile(input.FilePath)
		if err != nil {
			return "", fmt.Errorf("cannot read file: %w", err)
		}

	}
	minLen := input.MinLength
	if minLen <= 0 {
		minLen = defaultMinLength
	}

	maxRes := input.MaxResults
	if input.ResultOptions != nil || input.SearchOptions != nil {
		maxRes = maxMaxResults
	}
	if maxRes <= 0 {
		maxRes = defaultMaxResults
	}
	if maxRes > maxMaxResults {
		maxRes = maxMaxResults
	}

	enc := strings.ToLower(strings.TrimSpace(input.Encoding))
	if enc == "" {
		enc = "ascii"
	}

	if enc != "ascii" && enc != "utf8" && enc != "utf-8" && enc != "utf16le" {
		return "", fmt.Errorf("unsupported encoding: %s (use ascii, utf8 or utf16le)", enc)
	}
	mapper := tryPEMapper(input.FilePath)
	defer mapper.close()
	limit := input.MaxOutputChars
	if limit <= 0 {
		limit = defaultAnalyzeOutputChars
	}
	var out strings.Builder
	skip, left := input.ResultOffset, limit
	// Avoid copying a long printable run just to return one page of it.
	write := func(p []byte) bool {
		start := 0
		for start < len(p) && skip > 0 {
			_, n := utf8.DecodeRune(p[start:])
			start += n
			skip--
		}
		end := start
		for end < len(p) && left > 0 {
			_, n := utf8.DecodeRune(p[end:])
			end += n
			left--
		}
		out.Write(p[start:end])
		return end == len(p)
	}
	if input.view != nil {
		input.view.native = true
	}
	found := 0
	more := false
	for i := 0; i < len(data); {
		start, chars := i, 0
		var raw []byte
		if enc == "utf16le" {
			for i+1 < len(data) {
				r := rune(binary.LittleEndian.Uint16(data[i:]))
				size := 2
				if utf16.IsSurrogate(r) && i+3 < len(data) {
					r = utf16.DecodeRune(r, rune(binary.LittleEndian.Uint16(data[i+2:])))
					size = 4
				}
				if r == utf8.RuneError || !unicode.IsPrint(r) {
					break
				}
				raw = utf8.AppendRune(raw, r)
				i += size
				chars++
			}
		} else {
			for i < len(data) {
				b := data[i]
				if b >= 0x20 && b <= 0x7e {
					i++
				} else if enc != "ascii" {
					r, n := utf8.DecodeRune(data[i:])
					if r == utf8.RuneError || !isPrintableRune(r) {
						break
					}
					i += n
				} else {
					break
				}
				chars++
			}
			raw = data[start:i]
		}
		byteLength := i - start
		i++
		if enc == "utf16le" {
			i++
		}
		relative := start
		if !w.mapped {
			start += int(w.start)
		}
		if chars < minLen || (pattern != nil && !pattern.Match(raw)) {
			continue
		}
		if found == maxRes {
			more = true
			break
		}
		if v := input.view; v != nil {
			if len(raw) > maxViewBytes {
				return "", fmt.Errorf("string is too large for JSON; narrow pattern or use text output")
			}
			rec := resultRow{"encoding": enc, "chars": chars, "byte_length": byteLength}
			if w.mapped {
				v.address(rec, "", w.start+uint64(relative))
			} else {
				rec["offset"] = start
				if va, err := parseHexAddr(mapper.toVA(start)); err == nil {
					v.address(rec, "", va)
				}
			}
			v.addText(rec, "value", string(raw))
			if v.err != nil {
				return "", v.err
			}
			found++
			continue
		}
		prefix := fmt.Sprintf("0x%06x", start)
		if va := mapper.toVA(start); va != "" {
			prefix += " (" + va + ")"
		}
		if !write([]byte(prefix+": ")) || !write(raw) || !write([]byte("\n")) {
			return out.String() + fmt.Sprintf("\n... [continue with result_offset=%d]\n", input.ResultOffset+limit), nil
		}
		found++
	}
	if input.view != nil {
		input.view.partial = more
		return "", nil
	}
	summary := fmt.Sprintf("\n(%d strings found, min_length=%d, encoding=%s)", found, minLen, enc)
	if more {
		summary += fmt.Sprintf(" -- truncated at max_results=%d", maxRes)
	}
	if !write([]byte(summary)) {
		return out.String() + fmt.Sprintf("\n... [continue with result_offset=%d]\n", input.ResultOffset+limit), nil
	}
	if out.Len() == 0 {
		return fmt.Sprintf("result_offset %d is past the end of the strings output", input.ResultOffset), nil
	}
	return out.String(), nil
}

// isPrintableRune returns true for printable characters (excluding ASCII control chars).
func isPrintableRune(r rune) bool {
	// Allow space (0x20) through tilde (0x7E) and all non-ASCII Unicode
	if r >= 0x20 && r <= 0x7E {
		return true
	}
	// Tab is useful in strings
	if r == '\t' {
		return true
	}
	// Non-ASCII printable (CJK, Cyrillic, Arabic, etc.)
	return r > 0x7F
}
