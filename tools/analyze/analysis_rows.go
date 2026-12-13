package analyze

import (
	"encoding/hex"
	"fmt"
	"maps"
	"strings"
	"unicode/utf8"

	"agent-tool/common"
)

func instructionFields(row resultRow, line string) {
	line, comment, _ := strings.Cut(line, "  ; ")
	op, args, _ := strings.Cut(strings.TrimSpace(line), " ")
	row["kind"] = "instruction"
	row["mnemonic"] = op
	if s := strings.TrimSpace(args); s != "" {
		row["operands"] = s
	}
	if comment != "" {
		row["comment"] = comment
	}
}

func (v *analysisView) addText(row resultRow, key, s string) {
	const chunk = 4096
	for i := 0; ; i++ {
		if v.err != nil {
			return
		}
		n := min(chunk, len(s))
		for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
			n--
		}
		if n == 0 && len(s) > 0 {
			n = min(chunk, len(s))
		}
		item := maps.Clone(row)
		item[key] = s[:n]
		if i > 0 || n < len(s) {
			item["part"] = i
			item["more"] = n < len(s)
		}
		v.add(item)
		if n == len(s) {
			return
		}
		s = s[n:]
	}
}

// Keep section boundaries and free-form diagnostics for report-style operations.
func (v *analysisView) report(text string) {
	section := ""
	for line := range strings.SplitSeq(text, "\n") {
		if v.err != nil {
			return
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.Contains(s, "truncated at") || strings.Contains(s, "More imports available") || strings.Contains(s, "Stopped collecting") {
			v.partial = true
		}
		if strings.HasSuffix(s, ":") || strings.HasPrefix(s, "===") {
			section = strings.TrimSpace(strings.Trim(s, "=:"))
			v.addText(resultRow{"kind": "section"}, "name", section)
			continue
		}
		row := resultRow{}
		if section != "" && len(section) <= 128 {
			row["section"] = section
		}
		key, val, ok := strings.Cut(s, ":")
		val = strings.TrimSpace(val)
		if ok && (v.op == "function_at" || v.op == "ret_search" || v.op == "dataflow_search" || v.op == "pe_info") && len(key) < 96 && strings.HasPrefix(key, "0x") {
			if addr, err := parseHexAddr(key); err == nil {
				v.address(row, "", addr)
				if v.op == "function_at" {
					instructionFields(row, val)
					v.add(row)
				} else {
					v.addText(row, "text", val)
				}
				continue
			}
		}
		if ok && len(key) < 96 && !strings.ContainsAny(key, "\\\t") {
			row["field"] = key
			if v.op == "pe_info" && key == "Entry Point RVA" {
				if r, err := parseHexAddr(val); err == nil {
					v.address(row, "", v.base+r)
				}
			}
			if v.op == "function_at" && (key == "Start" || key == "End") && val != "" {
				if a, err := parseHexAddr(strings.Fields(val)[0]); err == nil {
					if key == "Start" {
						row["kind"] = "function"
					}
					v.address(row, "", a)
				}
			}
			v.addText(row, "value", val)
		} else {
			v.addText(row, "text", line)
		}
	}
}

func (v *analysisView) listing(in AnalyzeInput, blocks []disassemblyBlock, notes map[string][]analysisAnnotation, notice string) {
	v.native = true
	if notice != "" {
		v.add(resultRow{"warning": notice})
	}
	for idx, b := range blocks {
		raw := in.VA == ""
		if len(in.Ranges) > 0 {
			raw = in.Ranges[idx].Offset != nil
		}
		base, _ := parseHexAddr(in.BaseAddr)
		for line := range strings.SplitSeq(b.text, "\n") {
			if v.err != nil {
				return
			}
			if line == "" || strings.HasPrefix(line, "(") || strings.HasPrefix(line, "ranges[") {
				continue
			}
			row := resultRow{}
			if len(in.Ranges) > 0 {
				row["range_index"] = idx
			}
			key := disassemblyLineVA(line, b.base)
			if key == "" {
				if strings.Contains(line, "count limit") || strings.Contains(line, "truncated") {
					v.partial = true
				}
				v.addText(row, "note", line)
				continue
			}
			a, _ := parseHexAddr(key)
			if raw {
				row["offset"] = a - base
				row["address"] = fmt.Sprintf("%#x", a)
			} else {
				v.address(row, "", a)
			}
			_, asm, _ := strings.Cut(line, ":  ")
			if common.FlexBool(in.ShowBytes) {
				var data strings.Builder
				for {
					field, rest, ok := strings.Cut(asm, " ")
					if !ok || len(field) != 2 {
						break
					}
					if _, err := hex.DecodeString(field); err != nil {
						break
					}
					data.WriteString(field)
					asm = strings.TrimLeft(rest, " ")
					if len(asm) != len(rest) {
						break
					}
				}
				if data.Len() != 0 {
					row["bytes"] = data.String()
				}
			}
			if strings.HasPrefix(asm, ";") {
				row["kind"] = "data"
				row["text"] = asm
			} else {
				instructionFields(row, asm)
			}
			var comments []string
			for _, note := range notes[key] {
				if note.Kind == "instruction" || note.Kind == "function" {
					comments = append(comments, annotationText(note))
				}
			}
			if len(comments) > 0 {
				row["annotations"] = comments
			}
			v.add(row)
		}
	}
}

func (v *analysisView) references(refs []xrefResult, loc *xrefLocator, target uint64, maxRes int) {
	if len(refs) >= maxRes {
		v.partial = true
	}
	for _, ref := range refs {
		va := ref.lineVA()
		row := resultRow{"kind": ref.refType, "text": strings.TrimSpace(ref.line)}
		v.address(row, "", va)
		v.address(row, "target_", target)
		if name, entry := loc.function(va); entry != 0 {
			v.address(row, "function_", entry)
			row["function"] = name
		}
		v.add(row)
	}
}
