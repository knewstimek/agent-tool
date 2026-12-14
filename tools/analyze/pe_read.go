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
	VA          string        `json:"va,omitempty"`
	RVA         string        `json:"rva,omitempty"`
	SavedLayout string        `json:"saved_layout,omitempty" jsonschema:"Reuse a named disk layout."`
	Offset      *int64        `json:"offset,omitempty" jsonschema:"Raw file offset instead of va/rva."`
	Fields      []PEReadField `json:"fields,omitempty" jsonschema:"Named fields instead of types."`
	Layout      string        `json:"layout,omitempty" jsonschema:"Name a layout or reuse an earlier one in this request."`
	Stride      int           `json:"stride,omitempty" jsonschema:"Byte distance between records."`
	Types       string        `json:"types,omitempty" jsonschema:"Comma-separated packed fields: u8/i8 through u64/i64, f32, f64."`
	Count       int           `json:"count,omitempty" jsonschema:"Records to read (default 1)."`
	Nonzero     bool          `json:"nonzero,omitempty" jsonschema:"Skip all-zero byte records."`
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
	if err := expandStoredLayouts(&in); err != nil {
		return "", err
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
	if in.sourceView != nil {
		in.view.native = true
		in.view.partial = in.sourceView.partial
		q := in.Reads[0]
		rec, err := compilePERecord(q, map[string]peRecord{})
		if err != nil {
			return "", err
		}
		n := max(1, q.Count)
		if n > 4096/len(rec.columns)/len(in.sourceIDs) || rec.size+(n-1)*rec.stride > maxPEReadSpan/len(in.sourceIDs) {
			return "", fmt.Errorf("batch exceeds 4096 values or 1 MiB")
		}
		for i, id := range in.sourceIDs {
			ref := in.sourceView.refs[id]
			q.VA = ref.addr
			q.Offset = nil
			if ref.raw {
				off := int64(ref.fileOffset)
				q.Offset = &off
			}
			first := len(in.view.rows)
			if _, err := readPEBatch(in, file, f, base, []PERead{q}, i, id); err != nil {
				if in.view.err != nil {
					return "", in.view.err
				}
				in.view.partial = true
				in.view.add(resultRow{"source_index": id, "read": i, "error": err.Error()})
			} else if len(in.view.rows) == first {
				in.view.add(resultRow{"source_index": id, "read": i, "skipped": true})
			}
		}
		return "", in.view.err
	}
	return readPEBatch(in, file, f, base, in.Reads, 0, -1)
}
func readPEBatch(in AnalyzeInput, file *os.File, f *pe.File, base uint64, reads []PERead, first, source int) (string, error) {
	layouts := make(map[string]peRecord)
	var out strings.Builder
	if in.view != nil {
		in.view.native = true
	}
	remaining, budget := 4096, maxPEReadSpan
	for index, q := range reads {
		i := index + first
		rec, err := compilePERecord(q, layouts)
		if err != nil {
			return "", fmt.Errorf("reads[%d]: %w", i, err)
		}
		if q.Count == 0 {
			q.Count = 1
		}
		if q.Count < 1 || q.Count > remaining/len(rec.columns) {
			return "", fmt.Errorf("reads[%d]: positive count required, at most 4096 values total", i)
		}
		remaining -= q.Count * len(rec.columns)
		if rec.size > budget || q.Count-1 > (budget-rec.size)/rec.stride {
			return "", fmt.Errorf("reads[%d]: combined spans exceed 1 MiB", i)
		}
		span := (q.Count-1)*rec.stride + rec.size
		budget -= span
		var data []byte
		var start uint64
		if q.Offset != nil {
			if *q.Offset < 0 || *q.Offset > math.MaxInt64-int64(span) || q.RVA != "" || q.VA != "" {
				return "", fmt.Errorf("reads[%d]: provide a nonnegative file offset alone", i)
			}
			start = uint64(*q.Offset)
			data = make([]byte, span)
			_, err = file.ReadAt(data, *q.Offset)
		} else {
			if (q.VA == "") == (q.RVA == "") {
				return "", fmt.Errorf("reads[%d]: specify one va, rva or offset", i)
			}
			raw := q.RVA
			if q.VA != "" {
				raw = q.VA
			}
			rva, parseErr := parseHexAddr(raw)
			if parseErr != nil || q.VA != "" && rva < base {
				return "", fmt.Errorf("reads[%d]: invalid address", i)
			}
			if q.VA != "" {
				rva -= base
			}
			if rva > math.MaxUint32 || math.MaxUint64-base < rva+uint64(span)-1 {
				return "", fmt.Errorf("reads[%d]: address overflow", i)
			}
			start = base + rva
			data, err = peReadBytes(file, f, rva, span)
		}
		if err != nil {
			return "", fmt.Errorf("reads[%d]: %w", i, err)
		}
		for j := 0; j < q.Count; j++ {
			pos := j * rec.stride
			b := data[pos : pos+rec.size]
			if q.Nonzero && allZero(b, 0, len(b)) {
				continue
			}
			values := rec.decode(b)
			addr := start + uint64(pos)
			if in.view != nil {
				row := resultRow{"read": i, "index": j, "values": values}
				if source >= 0 {
					row["source_index"] = source
				}
				if rec.types != "" {
					row["types"] = rec.types
				}
				if q.Offset != nil {
					row["offset"] = addr
				} else {
					in.view.address(row, "", addr)
				}
				in.view.add(row)
				if in.view.err != nil {
					return "", in.view.err
				}
			} else {
				prefix := ""
				if q.Offset != nil {
					prefix = "offset="
				}
				fmt.Fprintf(&out, "%d[%d] %s%#x %v\n", i, j, prefix, addr, values)
				if out.Len() > in.MaxOutputChars {
					return "", fmt.Errorf("use output_format=json for paging or reduce count")
				}
			}
		}
	}
	return out.String(), nil
}
