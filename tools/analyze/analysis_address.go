package analyze

import (
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func analysisBase(path string) (uint64, bool) {
	if f, err := pe.Open(path); err == nil {
		defer f.Close()
		return peImageBase(f), f.OptionalHeader != nil
	}
	if f, err := elf.Open(path); err == nil {
		defer f.Close()
		var base uint64
		ok := false
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && (!ok || p.Vaddr < base) {
				base = p.Vaddr
				ok = true
			}
		}
		return base, ok
	}
	if f, err := macho.Open(path); err == nil {
		defer f.Close()
		if s := f.Segment("__TEXT"); s != nil {
			return s.Addr, true
		}
	}
	return 0, false
}

func prepareAnalysis(in *AnalyzeInput, op string, owner *mcp.ServerSession) (*analysisView, error) {
	if op == "decompile" && in.DecompileMode != "" && !strings.EqualFold(in.DecompileMode, "c") {
		// Inspection offsets index matching rows, not file addresses.
		start := in.Offset
		in.Offset = 0
		defer func() { in.Offset = start }()
	}
	format := strings.ToLower(strings.TrimSpace(in.OutputFormat))
	if format != "" && format != "text" && format != "json" {
		return nil, fmt.Errorf("output_format must be text or json")
	}
	if strings.HasPrefix(op, "annotation_") {
		if in.ResultID != "" || in.FromResult != "" || in.AddressFormat != "" {
			return nil, fmt.Errorf("annotations use their own JSON, IDs and address fields")
		}
		return nil, nil
	}
	if in.ResultID != "" {
		if in.ResultIndex != 0 {
			return nil, fmt.Errorf("use result_offset to page a result_id")
		}
		if in.FromResult != "" || format == "text" {
			return nil, fmt.Errorf("result_id reads a saved JSON page; omit from_result and text output")
		}
		v, err := in.scope.lookupView(in.ResultID, owner, in.FilePath)
		if err != nil {
			return nil, err
		}
		if v.op != op {
			return nil, fmt.Errorf("result_id is for %s; use from_result to start another analysis", v.op)
		}
		if in.AddressFormat != "" && !strings.EqualFold(in.AddressFormat, v.format) {
			return nil, fmt.Errorf("saved address format is fixed; rerun without result_id")
		}
		return v, nil
	}
	if in.FromResult != "" {
		source, err := in.scope.lookupView(in.FromResult, owner, in.FilePath)
		if err != nil {
			return nil, err
		}
		if in.ResultOptions != nil && len(in.ResultOptions.SourceRows) > 0 {
			if format != "json" || len(in.Reads) != 1 || in.Reads[0].VA != "" || in.Reads[0].RVA != "" || in.Reads[0].Offset != nil || in.VA != "" || in.RVA != "" || in.Offset != 0 {
				return nil, fmt.Errorf("source_rows requires one address-free reads template")
			}
			ids, err := sourceIndices(in.ResultOptions.SourceRows, len(source.refs))
			if err != nil {
				return nil, err
			}
			if len(ids) > 64 {
				return nil, fmt.Errorf("at most 64 source rows")
			}
			in.sourceView = source
			in.sourceIDs = ids
		} else if err := source.use(in, op); err != nil {
			return nil, err
		}
	} else if in.ResultIndex != 0 {
		return nil, fmt.Errorf("result_index requires from_result")
	}
	if in.AddressFormat != "" && format != "json" {
		return nil, fmt.Errorf("address_format requires output_format=json")
	}
	relative := in.RVA != "" && op != "pe_info"
	if !relative && format != "json" && !strings.HasPrefix(strings.ToLower(in.TargetEndVA), "rva:") {
		return nil, nil
	}
	var identity string
	if format == "json" {
		identity = resultIdentity(in.FilePath)
	}
	base, mapped := analysisBase(in.FilePath)
	if op == "ret_search" && in.BaseAddr != "" {
		var err error
		base, err = parseHexAddr(in.BaseAddr)
		if err != nil {
			return nil, err
		}
	}
	absolute := func(raw string) (string, error) {
		if !mapped {
			return "", fmt.Errorf("rva requires an image base from PE, ELF or Mach-O")
		}
		n, err := parseHexAddr(raw)
		if err != nil || n > 0xffffffff || n > ^uint64(0)-base {
			return "", fmt.Errorf("invalid or overflowing rva %q", raw)
		}
		return fmt.Sprintf("%#x", base+n), nil
	}
	if relative {
		if !vaOperations[op] && op != "decompile" && op != "ret_search" {
			return nil, fmt.Errorf("rva unsupported for %s", op)
		}
		if in.VA != "" || in.TargetVA != "" || in.TargetText != "" || in.Field != "" || in.Offset != 0 || in.Ranges != nil {
			return nil, fmt.Errorf("rva replaces va, target_va or offset; specify only one start")
		}
		var addrs []string
		for raw := range strings.SplitSeq(in.RVA, ",") {
			if len(addrs) > 0 && op != "decompile" && op != "ret_search" {
				return nil, fmt.Errorf("%s accepts one rva", op)
			}
			if len(addrs) >= 16 {
				return nil, fmt.Errorf("at most 16 rvas")
			}
			va, err := absolute(raw)
			if err != nil {
				return nil, err
			}
			addrs = append(addrs, va)
		}
		if op == "xref" {
			in.TargetVA = addrs[0]
		} else {
			in.VA = strings.Join(addrs, ",")
		}
		in.RVA = ""
	}
	if op == "xref" && strings.HasPrefix(strings.ToLower(in.TargetEndVA), "rva:") {
		end, err := absolute(in.TargetEndVA[4:])
		if err != nil {
			return nil, err
		}
		in.TargetEndVA = end
	}
	if format == "json" {
		if in.MaxOutputChars < 256 {
			return nil, fmt.Errorf("JSON output requires max_output_chars >= 256")
		}
		style := strings.ToLower(in.AddressFormat)
		if style == "" {
			style = "both"
		}
		if style != "va" && style != "rva" && style != "both" {
			return nil, fmt.Errorf("address_format must be va, rva or both")
		}
		v := &analysisView{scope: in.scope, owner: owner, op: op, identity: identity, format: style, base: base, mapped: mapped}
		if op == "bin_diff" {
			v.second = in.FilePathB
			v.secondIdentity = resultIdentity(in.FilePathB)
		}
		in.view = v
		if op == "pe_info" {
			in.MaxResults = hardPEImportResults
		}
		in.ResultOffset = 0
		in.MaxOutputChars = maxViewBytes
	}
	return nil, nil
}
