package analyze

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type resultRow map[string]any

type analysisView struct {
	scope          storageScope
	name           string
	owner          *mcp.ServerSession
	op, id, format string
	identity       string
	second         string
	secondIdentity string
	base           uint64
	mapped         bool
	rows           []json.RawMessage
	refs           []rowRef
	size           int
	queried        bool
	matched        int
	partial        bool
	native         bool
	err            error
}

type rowRef struct {
	addr, entry string
	fileOffset  int
	raw         bool
}

const maxViewBytes = 8 << 20

var savedViews struct {
	sync.Mutex
	list []*analysisView
}

func init() {
	common.OnIdleRelease(func() {
		savedViews.Lock()
		savedViews.list = nil
		savedViews.Unlock()
	})
}

func (v *analysisView) save() {
	savedViews.Lock()
	defer savedViews.Unlock()
	savedViews.list = append([]*analysisView{v}, savedViews.list...)
	size := 0
	for i, item := range savedViews.list {
		size += item.size
		if i >= 16 || size > 32<<20 {
			clear(savedViews.list[i:])
			savedViews.list = savedViews.list[:i]
			break
		}
	}
}

func resultIdentity(path string) string {
	key := fileIdentity(path)
	if key == "" {
		return ""
	}
	if generation := resultGeneration(path); generation != "" {
		return key + "|gen:" + generation
	}
	hash, err := sourceDigest(path)
	if err != nil {
		return ""
	}
	return key + "|sha256:" + hash
}

func (v *analysisView) matchesSource(path string) bool {
	return v.identity != "" && v.identity == resultIdentity(path) &&
		(v.second == "" || v.secondIdentity != "" && v.secondIdentity == resultIdentity(v.second))
}

func (s storageScope) lookupView(id string, owner *mcp.ServerSession, path string) (*analysisView, error) {
	savedViews.Lock()
	var found *analysisView
	for _, v := range savedViews.list {
		if v.id == id && v.owner == owner && v.scope == s {
			found = v
			break
		}
	}
	savedViews.Unlock()
	if found == nil {
		return nil, fmt.Errorf("unknown or expired result_id for this session; rerun the analysis")
	}
	if !found.matchesSource(path) {
		return nil, fmt.Errorf("analysis file changed or differs from the saved result; rerun the search")
	}
	return found, nil
}

func (v *analysisView) address(row resultRow, prefix string, va uint64) {
	if v.format != "rva" || !v.mapped || va < v.base {
		row[prefix+"va"] = fmt.Sprintf("%#x", va)
	}
	if v.format != "va" && v.mapped && va >= v.base {
		row[prefix+"rva"] = fmt.Sprintf("%#x", va-v.base)
	}
}

func (v *analysisView) addressOf(row resultRow, prefix string) string {
	if addr, ok := row[prefix+"va"].(string); ok {
		return addr
	}
	if rel, ok := row[prefix+"rva"].(string); ok && v.mapped {
		if r, err := parseHexAddr(rel); err == nil && r <= ^uint64(0)-v.base {
			return fmt.Sprintf("%#x", v.base+r)
		}
	}
	return ""
}

func (v *analysisView) add(row resultRow) {
	if v.err != nil {
		return
	}
	v.native = true
	data, err := json.Marshal(row)
	if err != nil {
		v.err = err
		return
	}
	v.size += len(data) + 128
	if len(data) > hardAnalyzeOutputChars-512 {
		v.err = fmt.Errorf("one JSON row exceeds max_output_chars; narrow the selection or reduce the per-function limit")
		return
	}
	if v.size > maxViewBytes {
		v.err = fmt.Errorf("JSON result exceeds 8 MiB; narrow the search or use a smaller range")
		return
	}
	v.rows = append(v.rows, data)
	ref := rowRef{addr: v.addressOf(row, ""), entry: v.addressOf(row, "function_")}
	if offset, ok := row["offset"]; ok && ref.addr == "" {
		switch n := offset.(type) {
		case json.Number:
			off, err := n.Int64()
			ref.fileOffset, ref.raw = int(off), err == nil && off >= 0 && int64(int(off)) == off
		case uint32:
			ref.fileOffset, ref.raw = int(n), int(n) >= 0
		case int:
			ref.fileOffset, ref.raw = n, n >= 0
		case int64:
			ref.fileOffset, ref.raw = int(n), n >= 0 && int64(int(n)) == n
		case uint64:
			ref.fileOffset, ref.raw = int(n), int(n) >= 0 && uint64(int(n)) == n
		}
	}
	if row["kind"] == "function" {
		ref.entry = ref.addr
	}
	v.refs = append(v.refs, ref)
}

func (v *analysisView) finish(text string, in AnalyzeInput) error {
	if !v.native {
		v.report(text)
	}
	if v.err != nil {
		return v.err
	}
	if err := v.transform(in); err != nil {
		return err
	}
	if !v.matchesSource(in.FilePath) {
		return fmt.Errorf("file changed during analysis; retry")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	v.id = hex.EncodeToString(token[:])
	v.save()
	return nil
}

type analysisPage struct {
	Operation string            `json:"operation"`
	ID        string            `json:"result_id"`
	ImageBase string            `json:"image_base,omitempty"`
	Offset    int               `json:"offset"`
	Total     int               `json:"total"`
	Matched   *int              `json:"matched,omitempty"`
	Next      int               `json:"next_offset,omitempty"`
	Partial   bool              `json:"partial,omitempty"`
	Rows      []json.RawMessage `json:"rows"`
}

func (v *analysisView) respond(in AnalyzeInput) (*mcp.CallToolResult, AnalyzeOutput, error) {
	start := min(len(v.rows), in.ResultOffset)
	page := analysisPage{Operation: v.op, ID: v.id, Offset: start, Total: len(v.rows), Partial: v.partial, Rows: []json.RawMessage{}}
	if v.mapped {
		page.ImageBase = fmt.Sprintf("%#x", v.base)
	}
	if v.queried {
		page.Matched = &v.matched
	}
	if in.ResultOptions != nil {
		if in.ResultOptions.Summary {
			data, _ := json.Marshal(page)
			if len(data) > in.MaxOutputChars {
				return errorResult("increase max_output_chars for JSON metadata")
			}
			return successResult(string(data))
		}
	}
	if start < len(v.rows) {
		page.Next = len(v.rows)
	}
	header, _ := json.Marshal(page)
	end, used := start, len(header)
	for end < len(v.rows) && (in.MaxResults <= 0 || end-start < in.MaxResults) {
		n := len(v.rows[end])
		if end != start {
			n++
		}
		if used+n > in.MaxOutputChars {
			break
		}
		used += n
		end++
	}
	if start < len(v.rows) && start == end {
		return errorResult(fmt.Sprintf("row %d needs a larger max_output_chars (try %d)", start, len(header)+len(v.rows[start])))
	}
	if end > start {
		page.Rows = v.rows[start:end]
	}
	page.Next = 0
	if end < len(v.rows) {
		page.Next = end
	}
	data, err := json.Marshal(page)
	if err != nil {
		return errorResult(err.Error())
	}
	if len(data) > in.MaxOutputChars {
		return errorResult("increase max_output_chars for JSON metadata")
	}
	return successResult(string(data))
}

func (v *analysisView) use(in *AnalyzeInput, op string) error {
	if in.ResultIndex < 0 || in.ResultIndex >= len(v.refs) {
		return fmt.Errorf("result_index is outside the saved rows")
	}
	if in.VA != "" || in.RVA != "" || in.TargetVA != "" || in.TargetEndVA != "" || in.TargetText != "" || in.Field != "" || in.Ranges != nil || in.Offset != 0 {
		return fmt.Errorf("from_result replaces the address; omit address fields and ranges")
	}
	if op == "pe_read" {
		if len(in.Reads) > len(v.refs)-in.ResultIndex {
			return fmt.Errorf("not enough saved rows for reads")
		}
		in.Reads = append([]PERead(nil), in.Reads...)
		for i, read := range in.Reads {
			addr := v.refs[in.ResultIndex+i].addr
			if addr == "" || read.VA != "" || read.RVA != "" || read.Offset != nil {
				return fmt.Errorf("reads[%d] needs a mapped source row and no explicit address", i)
			}
			in.Reads[i].VA = addr
		}
		return nil
	}
	if op == "instruction_search" || op == "dataflow_search" || op == "decompile" {
		in.selection = map[uint64]bool{}
		var targets []string
		for _, ref := range v.refs[in.ResultIndex:] {
			if ref.entry == "" {
				continue
			}
			va, err := parseHexAddr(ref.entry)
			if err != nil || in.selection[va] {
				continue
			}
			in.selection[va] = true
			targets = append(targets, ref.entry)
			if op == "decompile" && len(targets) == 16 {
				break
			}
		}
		if len(targets) == 0 {
			return fmt.Errorf("no known function entries in these rows; use instruction_search with function_summary")
		}
		if op == "decompile" {
			in.VA = strings.Join(targets, ",")
		} else if op == "instruction_search" && in.FunctionSummary == nil {
			in.FunctionSummary = &FunctionSummary{}
		}
		return nil
	}
	if !vaOperations[op] && op != "ret_search" {
		return fmt.Errorf("from_result requires an address operation or instruction_search")
	}
	ref := v.refs[in.ResultIndex]
	if ref.raw && (op == "disassemble" || op == "hexdump") {
		in.Offset = ref.fileOffset
		return nil
	}
	addr := ref.addr
	if addr == "" {
		return fmt.Errorf("source row has no mapped address; choose an addressed row")
	}
	if op == "xref" {
		in.TargetVA = addr
	} else {
		in.VA = addr
	}
	return nil
}
