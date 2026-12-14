package analyze

import (
	"debug/pe"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
)

type PERead struct {
	VA      string `json:"va,omitempty"`
	RVA     string `json:"rva,omitempty"`
	Types   string `json:"types" jsonschema:"Comma-separated packed fields: u8/i8 through u64/i64, f32, f64."`
	Count   int    `json:"count,omitempty" jsonschema:"Records to read (default 1)."`
	Nonzero bool   `json:"nonzero,omitempty" jsonschema:"Skip all-zero byte records."`
}

func peReadBytes(file *os.File, f *pe.File, rva uint64, size int) ([]byte, error) {
	var headers, image uint32
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		headers, image = h.SizeOfHeaders, h.SizeOfImage
	case *pe.OptionalHeader64:
		headers, image = h.SizeOfHeaders, h.SizeOfImage
	default:
		return nil, fmt.Errorf("PE optional header required")
	}
	end := rva + uint64(size)
	if end > uint64(image) {
		return nil, fmt.Errorf("range exceeds SizeOfImage")
	}
	buf := make([]byte, size)
	if end <= uint64(headers) {
		_, err := file.ReadAt(buf, int64(rva))
		return buf, err
	}
	for _, s := range f.Sections {
		start := uint64(s.VirtualAddress)
		if rva < start || end > start+uint64(max(s.VirtualSize, s.Size)) {
			continue
		}
		delta := rva - start
		if delta < uint64(s.Size) && s.Offset != 0 {
			n := min(uint64(size), uint64(s.Size)-delta)
			if _, err := file.ReadAt(buf[:n], int64(s.Offset)+int64(delta)); err != nil {
				return nil, err
			}
		}
		return buf, nil
	}
	return nil, fmt.Errorf("range must fit in the headers or one section")
}

func peField(t string, b []byte) any {
	le := binary.LittleEndian
	switch t {
	case "u8":
		return b[0]
	case "i8":
		return int8(b[0])
	case "u16":
		return le.Uint16(b)
	case "i16":
		return int16(le.Uint16(b))
	case "u32":
		return le.Uint32(b)
	case "i32":
		return int32(le.Uint32(b))
	case "u64":
		return strconv.FormatUint(le.Uint64(b), 10)
	case "i64":
		return strconv.FormatInt(int64(le.Uint64(b)), 10)
	case "f32":
		x := math.Float32frombits(le.Uint32(b))
		if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
			return fmt.Sprint(x)
		}
		return x
	case "f64":
		x := math.Float64frombits(le.Uint64(b))
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Sprint(x)
		}
		return x
	}
	panic("unvalidated PE field")
}

func opPERead(in AnalyzeInput) (string, error) {
	if len(in.Reads) < 1 || len(in.Reads) > 64 || in.VA != "" || in.Offset != 0 {
		return "", fmt.Errorf("provide 1-64 reads with addresses inside reads")
	}
	file, err := os.Open(in.FilePath)
	if err != nil {
		return "", err
	}
	defer file.Close()
	f, err := pe.NewFile(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	base := peImageBase(f)
	widths := map[string]int{"i8": 1, "u8": 1, "i16": 2, "u16": 2, "i32": 4, "u32": 4, "i64": 8, "u64": 8, "f32": 4, "f64": 8}
	var out strings.Builder
	if in.view != nil {
		in.view.native = true
	}
	remaining := 4096
	for i, q := range in.Reads {
		if (q.VA == "") == (q.RVA == "") {
			return "", fmt.Errorf("reads[%d]: specify one va or rva", i)
		}
		raw := q.RVA
		if q.VA != "" {
			raw = q.VA
		}
		rva, err := parseHexAddr(raw)
		if q.VA != "" {
			if rva < base {
				return "", fmt.Errorf("reads[%d]: va below image base", i)
			}
			rva -= base
		}
		if err != nil || rva > math.MaxUint32 {
			return "", fmt.Errorf("reads[%d]: invalid address", i)
		}
		fields := strings.SplitN(q.Types, ",", 17)
		if len(fields) > 16 {
			return "", fmt.Errorf("reads[%d]: at most 16 fields", i)
		}
		stride := 0
		for k, t := range fields {
			t = strings.TrimSpace(t)
			if widths[t] == 0 {
				return "", fmt.Errorf("reads[%d]: unknown type %q", i, t)
			}
			fields[k] = t
			stride += widths[t]
		}
		q.Types = strings.Join(fields, ",")
		if q.Count == 0 {
			q.Count = 1
		}
		if q.Count < 1 || q.Count > remaining/len(fields) {
			return "", fmt.Errorf("reads[%d]: positive count required, at most 4096 values total", i)
		}
		remaining -= q.Count * len(fields)
		if math.MaxUint64-base < rva+uint64(q.Count*stride)-1 {
			return "", fmt.Errorf("reads[%d]: VA overflow", i)
		}
		data, err := peReadBytes(file, f, rva, stride*q.Count)
		if err != nil {
			return "", fmt.Errorf("reads[%d]: %w", i, err)
		}
		for j := 0; j < q.Count; j++ {
			b := data[j*stride : (j+1)*stride]
			if q.Nonzero && allZero(b, 0, len(b)) {
				continue
			}
			values := make([]any, len(fields))
			for k, t := range fields {
				values[k] = peField(t, b)
				b = b[widths[t]:]
			}
			va := base + rva + uint64(j*stride)
			if in.view != nil {
				row := resultRow{"read": i, "index": j, "types": q.Types, "values": values}
				in.view.address(row, "", va)
				in.view.add(row)
			} else {
				fmt.Fprintf(&out, "%d[%d] %#x %v\n", i, j, va, values)
				if out.Len() > in.MaxOutputChars {
					return "", fmt.Errorf("use output_format=json for paging or reduce count")
				}
			}
		}
	}
	return out.String(), nil
}
