package analyze

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

func projectCharsets(label string) ([]*binaryCharset, string, error) {
	labels := strings.Split(label, ",")
	if len(labels) > 16 {
		return nil, "", fmt.Errorf("at most 16 encodings")
	}
	seen := map[string]bool{}
	var codecs []*binaryCharset
	var names []string
	for _, name := range labels {
		c, err := newBinaryCharset(name)
		if err != nil {
			return nil, "", err
		}
		if seen[c.name] {
			continue
		}
		seen[c.name] = true
		codecs = append(codecs, c)
		names = append(names, c.name)
	}
	return codecs, strings.Join(names, ","), nil
}

// Retain only a display prefix. Once truncated, hash the entire run including
// later blocks so a suffix edit cannot compare equal to the previous version.
type indexedRun struct {
	preview []byte
	tail    []byte
	digest  hash.Hash
	chars   int
}

func (r *indexedRun) reset() {
	r.preview = r.preview[:0]
	r.tail = r.tail[:0]
	r.digest = nil
	r.chars = 0
}
func (r *indexedRun) overflow() {
	if r.digest == nil {
		r.digest = sha256.New()
		io.WriteString(r.digest, "string")
		r.digest.Write(r.preview)
	}
	if len(r.tail) >= 4096 {
		r.digest.Write(r.tail)
		r.tail = r.tail[:0]
	}
}
func (r *indexedRun) addASCII(c byte) {
	if len(r.preview) < 4096 {
		r.preview = append(r.preview, c)
	} else {
		r.overflow()
		r.tail = append(r.tail, c)
	}
	r.chars++
}
func (r *indexedRun) add(s string) {
	if r.digest == nil && len(r.preview)+len(s) <= 4096 {
		r.preview = append(r.preview, s...)
	} else {
		r.overflow()
		r.tail = append(r.tail, s...)
	}
	r.chars += utf8.RuneCountInString(s)
}
func (r *indexedRun) emit(put projectPut, enc string, start, end int64) error {
	row := resultRow{"offset": start, "length": end - start, "value": string(r.preview), "encoding": enc, "chars": r.chars, "truncated": r.digest != nil}
	if r.digest != nil {
		r.digest.Write(r.tail)
		row["digest"] = fmt.Sprintf("%x", r.digest.Sum(nil))
	}
	key := fmt.Sprintf("%016x", start)
	if enc != "ascii" {
		key += ":" + enc
	}
	return put("string", key, row)
}

func (p *analysisProject) indexEncodedStrings(m projectMember, c *binaryCharset, minLen int, put projectPut) error {
	file, err := os.Open(m.Path)
	if err != nil {
		return err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 128<<10)
	var run indexedRun
	var start, pos int64
	for {
		if err = p.ctx.Err(); err != nil {
			return err
		}
		b, readErr := reader.Peek(4)
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		var text string
		var n int
		if len(b) > 0 {
			text, n = c.next(b)
		}
		first, _ := utf8.DecodeRuneInString(text)
		if first == utf8.RuneError || !unicode.IsPrint(first) {
			if run.chars >= minLen {
				if err = run.emit(put, c.name, start, pos); err != nil {
					return err
				}
			}
			if len(b) == 0 {
				return nil
			}
			run.reset()
			start = pos + int64(n)
		} else {
			run.add(text)
		}
		if _, err = reader.Discard(n); err != nil {
			return err
		}
		pos += int64(n)
	}
}
