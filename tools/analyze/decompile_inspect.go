package analyze

import (
	"fmt"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/decomp"
)

func inspectionQuery(in AnalyzeInput) (*decomp.Query, error) {
	mode := strings.ToLower(strings.TrimSpace(in.DecompileMode))
	switch mode {
	case "", "c":
		if in.Query != "" {
			return nil, fmt.Errorf("decompile query requires dataflow")
		}
		return nil, nil
	case "summary", "cfg":
		if in.Mnemonic != "" {
			return nil, fmt.Errorf("mnemonic requires pcode or dataflow")
		}
	case "pcode", "dataflow":
	default:
		return nil, fmt.Errorf("decompile_mode must be c, summary, cfg, pcode or dataflow")
	}
	if in.LineNumbers {
		return nil, fmt.Errorf("line_numbers requires decompile_mode=c")
	}
	if in.Offset < 0 || mode == "summary" && in.Offset != 0 {
		return nil, fmt.Errorf("use a non-negative offset for detail rows only")
	}
	if in.Count < 0 || in.Count > 4096 {
		return nil, fmt.Errorf("decompile count must be 1..4096 or omitted")
	}
	q := &decomp.Query{View: mode, Opcode: in.Mnemonic, Offset: in.Offset, Limit: in.Count, Flow: in.Query}
	if err := q.Validate(); err != nil {
		return nil, err
	}
	return q, nil
}

func renderInspection(sb *strings.Builder, in AnalyzeInput, r decompileLine) {
	report, v, mode := r.Inspection, in.view, in.DecompileMode
	if v == nil {
		fmt.Fprintf(sb, "%s @ %#x [%s]\n", r.Name, r.Entry, mode)
		r.diagnostics(nil, sb)
		if r.Note != "" {
			fmt.Fprintln(sb, r.Note)
		}
		if len(r.Assumed) > 0 {
			fmt.Fprintf(sb, "assumed branches: %s\n", hexList(r.Assumed))
		}
		if len(r.Bounded) > 0 {
			fmt.Fprintln(sb, "flow restricted to unwind ranges")
		}
		for _, w := range r.Warnings {
			fmt.Fprintln(sb, "warning:", w)
		}
		if mode != "summary" {
			fmt.Fprintf(sb, "%d matches", report.Total)
			if report.Next != 0 {
				fmt.Fprintf(sb, ", continue with offset=%d", report.Next)
			}
			sb.WriteByte('\n')
		}
	} else {
		v.native = true
		if report.Next != 0 || in.Offset > 0 {
			v.partial = true
		}
	}
	add := func(row resultRow, addr uint64, i int) {
		row["kind"], row["name"] = mode, r.Name
		v.address(row, "function_", r.Entry)
		v.address(row, "", addr)
		if mode != "summary" {
			row["index"] = in.Offset + i
			row["matches"] = report.Total
			if report.Next != 0 {
				row["next_start"] = report.Next
			}
		}
		if len(r.Bounded) > 0 {
			row["bounded"] = true
		}
		if len(r.Assumed) > 0 {
			row["assumed"] = hexList(r.Assumed)
		}
		if r.Note != "" {
			row["note"] = r.Note
		}
		if len(r.Warnings) > 0 {
			row["warning_count"] = len(r.Warnings)
			if i == 0 {
				row["warnings"] = r.Warnings[:min(8, len(r.Warnings))]
			}
		}
		if i == 0 {
			r.diagnostics(row, nil)
		} else if len(r.Warnings)+len(r.Assumed)+len(r.Bounded) > 0 {
			row["confidence"] = "limited"
		}
		v.add(row)
	}
	switch mode {
	case "summary":
		s := report.Summary
		if v == nil {
			fmt.Fprintf(sb, "instructions=%d blocks=%d edges=%d branches=%d calls=%d indirect_calls=%d loads=%d stores=%d returns=%d\n", s.Instructions, s.Blocks, s.Edges, s.Branches, s.Calls, s.IndirectCalls, s.Loads, s.Stores, s.Returns)
			if len(s.DirectTargets) > 0 {
				fmt.Fprintf(sb, "direct targets: %s\n", hexList(s.DirectTargets))
			}
			if s.UnresolvedJumps > 0 {
				fmt.Fprintf(sb, "unresolved_jumps=%d\n", s.UnresolvedJumps)
			}
			return
		}
		row := resultRow{"instructions": s.Instructions, "blocks": s.Blocks, "edges": s.Edges, "branches": s.Branches, "calls": s.Calls, "indirect_calls": s.IndirectCalls, "loads": s.Loads, "stores": s.Stores, "returns": s.Returns}
		var targets []resultRow
		row["unresolved_jumps"] = s.UnresolvedJumps
		for _, a := range s.DirectTargets {
			item := resultRow{}
			v.address(item, "", a)
			targets = append(targets, item)
		}
		if len(targets) > 0 {
			row["direct_targets"] = targets
		}
		add(row, r.Entry, 0)
	case "cfg":
		for i, b := range report.Blocks {
			if v == nil {
				fmt.Fprintf(sb, "B%d %#x..%#x -> %v\n", b.ID, b.Start, b.Last, b.Successors)
				continue
			}
			row := resultRow{"block": b.ID, "successors": b.Successors}
			v.address(row, "last_", b.Last)
			add(row, b.Start, i)
		}
	default:
		for i, o := range report.Operations {
			if v == nil {
				fmt.Fprintf(sb, "%d %#x ", in.Offset+i, o.Address)
				if o.Block >= 0 {
					fmt.Fprintf(sb, "B%d ", o.Block)
				}
				if o.Output != "" {
					fmt.Fprintf(sb, "%s = ", o.Output)
				}
				fmt.Fprintf(sb, "%s(%s)", o.Opcode, strings.Join(o.Inputs, ", "))
				renderFlow(sb, nil, nil, o)
				sb.WriteByte('\n')
				continue
			}
			row := resultRow{"opcode": o.Opcode, "inputs": o.Inputs}
			if o.Output != "" {
				row["output"] = o.Output
			}
			if o.Block >= 0 {
				row["block"] = o.Block
			}
			renderFlow(nil, v, row, o)
			add(row, o.Address, i)
		}
	}
}

func renderFlow(sb *strings.Builder, v *analysisView, row resultRow, o decomp.Operation) {
	f := o.Flow
	if f == nil {
		return
	}
	put := func(k string, x any) {
		if row != nil {
			row[k] = x
		} else {
			fmt.Fprintf(sb, " %s=%v", k, x)
		}
	}
	unresolved := strings.Contains(o.Output, "?") || strings.Contains(f.Expression, "?")
	for _, input := range o.Inputs {
		unresolved = unresolved || strings.Contains(input, "?")
	}
	if f.Link != nil {
		for _, xs := range [][]string{f.Link.Arguments, f.Link.Returns} {
			for _, x := range xs {
				unresolved = unresolved || strings.Contains(x, "?")
			}
		}
	}
	if unresolved {
		put("unresolved", true)
		put("confidence", "limited")
	}
	if l := f.Link; l != nil {
		put("inferred", true)
		if row != nil && !unresolved {
			row["confidence"] = "inferred"
		}
		if l.NoReturn {
			put("no_return", true)
		}
		if l.Name != "" {
			put("callee", l.Name)
		}
		if l.Target != nil {
			if v != nil {
				v.address(row, "callee_", *l.Target)
			} else {
				put("callee_va", fmt.Sprintf("%#x", *l.Target))
			}
		}
		if len(l.Arguments) > 0 {
			put("arguments", l.Arguments)
		}
		if len(l.Returns) > 0 {
			put("returns", l.Returns)
		}
		return
	}
	if i := strings.LastIndexByte(o.Output, '#'); i >= 0 {
		if row != nil {
			row["value_id"] = o.Output[i:]
		}
		put("use_count", f.References)
	}
	if f.Expression != "" {
		put("expression", f.Expression)
	}
	if b := f.Bounds; b != nil {
		if row != nil && !unresolved && b.Source != "constant" {
			row["confidence"] = "estimated"
		}
		put("bits", b.Bits)
		put("nz_mask", fmt.Sprintf("%#x", b.NZMask))
		put("known_zero", fmt.Sprintf("%#x", b.KnownZero))
		put("unsigned_min", b.Min)
		put("unsigned_max", b.Max)
		put("step", b.Step)
		put("range_source", b.Source)
	}
}
