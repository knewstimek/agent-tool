package analyze

import "encoding/json"

const maxJoinRows = 10000

func joinKey(row resultRow, fields []string) string {
	vals := make([]any, len(fields))
	for i, f := range fields {
		val, ok := rowField(row, f)
		if !ok || val == nil {
			return ""
		}
		vals[i] = val
	}
	encoded, _ := json.Marshal(vals)
	return string(encoded)
}
func (q ResultOptions) joinRows(v *analysisView, left, right []resultRow, ids, rightIDs []int) []resultRow {
	index := map[string][]int{}
	for i, r := range right {
		if key := joinKey(r, q.RightKeys); key != "" {
			index[key] = append(index[key], i)
		}
	}
	budget := maxViewBytes
	var out []resultRow
	for i, l := range left {
		source := i
		if ids != nil {
			source = ids[i]
		}
		matches := index[joinKey(l, q.Keys)]
		if len(matches) == 0 && q.Join == "left" {
			matches = []int{-1}
		}
		for _, j := range matches {
			row := resultRow{"left_index": source, "right_index": nil, "left": map[string]any(l), "right": nil}
			if j >= 0 {
				row["right_index"] = j
				if rightIDs != nil {
					row["right_index"] = rightIDs[j]
				}
				row["right"] = map[string]any(right[j])
			}
			data, _ := json.Marshal(row)
			if len(out) >= maxJoinRows || len(data)+128 > budget {
				v.partial = true
				return out
			}
			budget -= len(data) + 128
			out = append(out, row)
		}
	}
	return out
}
