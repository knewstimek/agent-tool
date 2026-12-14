package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

type ResultOptions struct {
	SourceRows []string       `json:"source_rows,omitempty" jsonschema:"pe_read from_result indices or inclusive ranges."`
	Filter     []RowCondition `json:"filter,omitempty"`
	Any        bool           `json:"any,omitempty"`
	Select     []string       `json:"select,omitempty"`
	Distinct   []string       `json:"distinct,omitempty"`
	Sort       []string       `json:"sort,omitempty" jsonschema:"Field paths, prefix - for descending."`
	Top        int            `json:"top,omitempty"`
	GroupBy    []string       `json:"group_by,omitempty"`
	Aggregate  []string       `json:"aggregate,omitempty" jsonschema:"count, sum:field, min:field or max:field."`
	Rows       []string       `json:"rows,omitempty" jsonschema:"Source indices or inclusive ranges, e.g. 0, 3-5."`
	Set        string         `json:"set,omitempty"`
	Other      string         `json:"other,omitempty" jsonschema:"Second result_id for union, intersection or difference."`
	Keys       []string       `json:"keys,omitempty"`
	Summary    bool           `json:"summary,omitempty" jsonschema:"Save rows but return metadata only."`
}
type RowCondition struct {
	Field string `json:"field"`
	Op    string `json:"op" jsonschema:"eq ne lt le gt ge contains exists missing"`
	Value string `json:"value,omitempty"`
}

func rowField(r resultRow, key string) (any, bool) {
	if val, ok := r[key]; ok {
		return val, true
	}
	var x any = map[string]any(r)
	for _, part := range strings.Split(key, ".") {
		switch o := x.(type) {
		case map[string]any:
			var ok bool
			x, ok = o[part]
			if !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || i < 0 || i >= len(o) {
				return nil, false
			}
			x = o[i]
		default:
			return nil, false
		}
	}
	return x, true
}

func rowNum(x any) *big.Rat {
	s := fmt.Sprint(x)
	if len(s) == 0 || len(s) > 128 || strings.ContainsAny(s, "/_pP") {
		return nil
	}
	if !strings.HasPrefix(s, "0x") {
		if i := strings.IndexAny(s, "eE"); i >= 0 {
			exp, err := strconv.Atoi(s[i+1:])
			if err != nil || exp > 350 || exp < -350 {
				return nil
			}
		}
		if strings.Trim(s, "0123456789eE+-.") != "" {
			return nil
		}
	}
	n, _ := new(big.Rat).SetString(s)
	return n
}
func rowCmp(a, b any) int {
	x, y := rowNum(a), rowNum(b)
	if x != nil && y != nil {
		return x.Cmp(y)
	}
	if x != nil {
		return -1
	}
	if y != nil {
		return 1
	}
	return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
}
func (q RowCondition) match(r resultRow) bool {
	a, ok := rowField(r, q.Field)
	if q.Op == "missing" {
		return !ok
	}
	if !ok {
		return false
	}
	if q.Op == "exists" {
		return true
	}
	if q.Op == "contains" {
		return strings.Contains(fmt.Sprint(a), q.Value)
	}
	c := rowCmp(a, q.Value)
	switch q.Op {
	case "eq":
		return c == 0
	case "ne":
		return c != 0
	case "lt":
		return c < 0
	case "gt":
		return c > 0
	case "le":
		return c <= 0
	case "ge":
		return c >= 0
	}
	return false
}

func rowProject(row resultRow, keys []string) resultRow {
	out := resultRow{}
	for _, key := range keys {
		if v, ok := rowField(row, key); ok {
			out[key] = v
		}
	}
	return out
}
func rowKey(row resultRow, keys []string) string {
	if len(keys) > 0 {
		row = rowProject(row, keys)
	}
	b, _ := json.Marshal(row)
	return string(b)
}
func sourceIndices(spec []string, n int) ([]int, error) {
	if len(spec) == 0 {
		return nil, nil
	}
	var ids []int
	seen := map[int]bool{}
	for _, s := range spec {
		a, b, has := strings.Cut(s, "-")
		if !has {
			b = a
		}
		i, e := strconv.Atoi(a)
		j, f := strconv.Atoi(b)
		if e != nil || f != nil || i < 0 || i > j || j >= n {
			return nil, fmt.Errorf("invalid row range %q for %d rows", s, n)
		}
		if j-i+1 > n-len(ids) {
			return nil, fmt.Errorf("overlapping row ranges")
		}
		for ; i <= j; i++ {
			if seen[i] {
				return nil, fmt.Errorf("duplicate row %d", i)
			}
			seen[i] = true
			ids = append(ids, i)
		}
	}
	return ids, nil
}
func decodeRows(v *analysisView, ids []int) ([]resultRow, error) {
	n := len(v.rows)
	if ids != nil {
		n = len(ids)
	}
	rows := make([]resultRow, n)
	for i := range rows {
		k := i
		if ids != nil {
			k = ids[i]
		}
		d := json.NewDecoder(bytes.NewReader(v.rows[k]))
		d.UseNumber()
		if err := d.Decode(&rows[i]); err != nil {
			return nil, err
		}
	}
	return rows, nil
}
func (q ResultOptions) combine(v *analysisView, path string, rows []resultRow) ([]resultRow, error) {
	if q.Set == "" && q.Other == "" {
		return rows, nil
	}
	if q.Set != "union" && q.Set != "intersection" && q.Set != "difference" {
		return nil, fmt.Errorf("set requires union, intersection or difference")
	}
	other, err := lookupView(q.Other, v.owner, path)
	if err != nil {
		return nil, err
	}
	if v.secondIdentity != other.secondIdentity {
		return nil, fmt.Errorf("different second files")
	}
	if v.format != other.format {
		return nil, fmt.Errorf("use matching address formats")
	}
	v.partial = v.partial || other.partial
	rhs, err := decodeRows(other, nil)
	if err != nil {
		return nil, err
	}
	right := map[string]bool{}
	for _, r := range rhs {
		right[rowKey(r, q.Keys)] = true
	}
	if q.Set == "union" {
		rows = append(rows, rhs...)
	}
	seen := map[string]bool{}
	out := rows[:0]
	for _, r := range rows {
		key := rowKey(r, q.Keys)
		if seen[key] || q.Set == "difference" && right[key] || q.Set == "intersection" && !right[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	return out, nil
}

func (q ResultOptions) group(rows []resultRow) ([]resultRow, error) {
	if len(q.Aggregate) == 0 && len(q.GroupBy) == 0 {
		return rows, nil
	}
	if len(q.Aggregate) == 0 {
		q.Aggregate = []string{"count"}
	}
	used := map[string]bool{}
	for _, spec := range q.Aggregate {
		if used[spec] {
			return nil, fmt.Errorf("duplicate aggregate %s", spec)
		}
		used[spec] = true
		op, field, _ := strings.Cut(spec, ":")
		if spec != "count" && (field == "" || op != "sum" && op != "min" && op != "max") {
			return nil, fmt.Errorf("invalid aggregate %q", spec)
		}
		for _, k := range q.GroupBy {
			if k == spec {
				return nil, fmt.Errorf("group key conflicts with %s", k)
			}
		}
	}
	var out []resultRow
	groups := map[string]resultRow{}
	if len(q.GroupBy) == 0 {
		r := resultRow{}
		groups[""] = r
		out = append(out, r)
	}
	for _, r := range rows {
		k := ""
		if len(q.GroupBy) > 0 {
			k = rowKey(r, q.GroupBy)
		}
		g := groups[k]
		if g == nil {
			g = rowProject(r, q.GroupBy)
			groups[k] = g
			out = append(out, g)
		}
		for _, spec := range q.Aggregate {
			if spec == "count" {
				n, _ := g[spec].(int)
				g[spec] = n + 1
				continue
			}
			op, key, _ := strings.Cut(spec, ":")
			x, ok := rowField(r, key)
			if !ok || x == nil {
				continue
			}
			prev := g[spec]
			if op == "sum" {
				n := rowNum(x)
				if n == nil {
					return nil, fmt.Errorf("%s needs numeric values", spec)
				}
				if prev != nil {
					n.Add(n, prev.(*big.Rat))
				}
				g[spec] = n
			} else if prev == nil || op == "min" && rowCmp(x, prev) < 0 || op == "max" && rowCmp(x, prev) > 0 {
				g[spec] = x
			}
		}
	}
	for _, r := range out {
		for _, spec := range q.Aggregate {
			if spec == "count" && r[spec] == nil {
				r[spec] = 0
			}
			if n, ok := r[spec].(*big.Rat); ok {
				if n.IsInt() {
					r[spec] = n.Num().String()
				} else {
					r[spec] = strings.TrimRight(strings.TrimRight(n.FloatString(n.Denom().BitLen()), "0"), ".")
				}
			}
		}
	}
	return out, nil
}

func (v *analysisView) transform(in AnalyzeInput) error {
	q := in.ResultOptions
	if q == nil {
		return nil
	}
	v.queried = true
	if q.Top < 0 || len(q.Filter)+len(q.Select)+len(q.Sort)+len(q.Distinct)+len(q.GroupBy)+len(q.Aggregate)+len(q.Keys) > 64 {
		return fmt.Errorf("use nonnegative top and at most 64 field options")
	}
	for _, f := range q.Filter {
		switch f.Op {
		case "eq", "ne", "lt", "gt", "le", "ge", "contains", "exists", "missing":
		default:
			return fmt.Errorf("invalid filter op %q", f.Op)
		}
	}
	ids, err := sourceIndices(q.Rows, len(v.rows))
	if err != nil {
		return err
	}
	rows, err := decodeRows(v, ids)
	if err != nil {
		return err
	}
	rows, err = q.combine(v, in.FilePath, rows)
	if err != nil {
		return err
	}
	kept := rows[:0]
	seen := map[string]bool{}
	for _, row := range rows {
		keep := true
		for _, f := range q.Filter {
			keep = f.match(row)
			if keep == q.Any {
				break
			}
		}
		if !keep {
			continue
		}
		v.matched++
		if len(q.Distinct) > 0 {
			k := rowKey(row, q.Distinct)
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		kept = append(kept, row)
	}
	rows, err = q.group(kept)
	if err != nil {
		return err
	}
	if len(q.Sort) > 0 {
		sort.SliceStable(rows, func(i, j int) bool {
			for _, key := range q.Sort {
				k := strings.TrimPrefix(key, "-")
				a, ok := rowField(rows[i], k)
				b, ok2 := rowField(rows[j], k)
				if ok != ok2 {
					return ok
				}
				c := rowCmp(a, b)
				if c != 0 {
					return (c < 0) == (k == key)
				}
			}
			return false
		})
	}
	if q.Top > 0 && q.Top < len(rows) {
		rows = rows[:q.Top]
	}
	v.rows = nil
	v.refs = nil
	v.size = 0
	for _, r := range rows {
		if len(q.Select) > 0 {
			r = rowProject(r, q.Select)
		}
		v.add(r)
		if v.err != nil {
			return v.err
		}
	}
	return nil
}
