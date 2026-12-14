package analyze

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"
)

const maxPEReadSpan = 1 << 20

type PEReadField struct {
	Name     string `json:"name" jsonschema:"Dotted names create nested objects."`
	Type     string `json:"type" jsonschema:"Numeric type, bytes, utf8, utf16le or text."`
	Encoding string `json:"encoding,omitempty" jsonschema:"Required for text. See analyze/strings."`
	Offset   *int   `json:"offset,omitempty" jsonschema:"Byte offset from record start. Default follows the furthest field end."`
	Length   int    `json:"length,omitempty" jsonschema:"Byte width for bytes or text."`
}

type peColumn struct {
	codec      *binaryCharset
	path       []string
	kind       string
	start, end int
}

type peRecord struct {
	columns      []peColumn
	types        string
	size, stride int
}

func compilePERecord(q PERead, layouts map[string]peRecord) (peRecord, error) {
	var rec peRecord
	if len(q.Layout) > 64 {
		return rec, fmt.Errorf("layout name exceeds 64 bytes")
	}
	if prev, ok := layouts[q.Layout]; ok {
		if q.Types != "" || q.Fields != nil || q.Stride != 0 {
			return rec, fmt.Errorf("omit fields, types and stride when reusing layout %q", q.Layout)
		}
		return prev, nil
	}
	fields := q.Fields
	if q.Types != "" {
		if fields != nil {
			return rec, fmt.Errorf("choose types or fields")
		}
		for _, kind := range strings.SplitN(q.Types, ",", 17) {
			fields = append(fields, PEReadField{Type: strings.TrimSpace(kind)})
		}
	}
	if len(fields) == 0 || len(fields) > 16 {
		return rec, fmt.Errorf("provide 1-16 fields or types, or a previously defined layout")
	}
	widths := map[string]int{"i8": 1, "u8": 1, "i16": 2, "u16": 2, "i32": 4, "u32": 4, "i64": 8, "u64": 8, "f32": 4, "f64": 8}
	names := map[string]bool{}
	var types []string
	for _, field := range fields {
		col := peColumn{kind: field.Type, start: rec.size}
		if q.Types == "" {
			name := field.Name
			if len(name) > 64 || strings.Count(name, ".") > 7 {
				return rec, fmt.Errorf("field name exceeds 64 bytes or 8 components")
			}
			col.path = strings.Split(name, ".")
			for _, part := range col.path {
				if strings.TrimSpace(part) == "" {
					return rec, fmt.Errorf("empty field name component")
				}
			}
			for other := range names {
				if name == other || strings.HasPrefix(other, name+".") || strings.HasPrefix(name, other+".") {
					return rec, fmt.Errorf("conflicting field %q", name)
				}
			}
			names[name] = true
		} else {
			types = append(types, col.kind)
		}
		width := widths[col.kind]
		if field.Encoding != "" && col.kind != "text" {
			return rec, fmt.Errorf("encoding requires text")
		}
		switch col.kind {
		case "text":
			codec, err := newBinaryCharset(field.Encoding)
			if err != nil {
				return rec, err
			}
			width = field.Length
			if width < 1 || width > 4096 || width%codec.unit != 0 {
				return rec, fmt.Errorf("text length must be 1-4096 bytes aligned to %d", codec.unit)
			}
			col.codec = codec
		case "bytes", "utf8", "utf16le":
			width = field.Length
			if width < 1 || width > 4096 || col.kind == "utf16le" && width%2 != 0 {
				return rec, fmt.Errorf("length must be 1-4096 bytes and even for utf16le")
			}
		default:
			if width == 0 || field.Length != 0 {
				return rec, fmt.Errorf("invalid type or length for %q", col.kind)
			}
		}
		if field.Offset != nil {
			col.start = *field.Offset
		}
		if col.start < 0 || col.start > maxPEReadSpan-width {
			return rec, fmt.Errorf("field offset outside record limit")
		}
		col.end = col.start + width
		rec.size = max(rec.size, col.end)
		rec.columns = append(rec.columns, col)
	}
	rec.types = strings.Join(types, ",")
	rec.stride = q.Stride
	if rec.stride == 0 {
		rec.stride = rec.size
	}
	if rec.stride < rec.size || rec.stride > maxPEReadSpan {
		return rec, fmt.Errorf("stride must cover the record and be at most 1 MiB")
	}
	if q.Layout != "" {
		layouts[q.Layout] = rec
	}
	return rec, nil
}

func (c peColumn) value(b []byte) any {
	b = b[c.start:c.end]
	switch c.kind {
	case "text":
		return c.codec.decode(b, true)
	case "bytes":
		return hex.EncodeToString(b)
	case "utf8":
		head, _, _ := bytes.Cut(b, []byte{0})
		return strings.ToValidUTF8(string(head), "�")
	case "utf16le":
		units := make([]uint16, 0, len(b)/2)
		for len(b) > 0 {
			u := binary.LittleEndian.Uint16(b)
			if u == 0 {
				break
			}
			units = append(units, u)
			b = b[2:]
		}
		return string(utf16.Decode(units))
	default:
		return peField(c.kind, b)
	}
}

func (rec peRecord) decode(b []byte) any {
	if rec.types != "" {
		values := make([]any, len(rec.columns))
		for i, col := range rec.columns {
			values[i] = col.value(b)
		}
		return values
	}
	values := map[string]any{}
	for _, col := range rec.columns {
		obj := values
		for _, key := range col.path[:len(col.path)-1] {
			if obj[key] == nil {
				obj[key] = map[string]any{}
			}
			obj = obj[key].(map[string]any)
		}
		obj[col.path[len(col.path)-1]] = col.value(b)
	}
	return values
}
