package analyze

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

type statSpec struct {
	label, op, key string
	pct            int
	width          *big.Rat
}

func parseStat(s string) (statSpec, error) {
	op, k, _ := strings.Cut(s, ":")
	a := statSpec{label: s, op: op, key: k}
	if s == "count" {
		return a, nil
	}
	if k == "" {
		return a, fmt.Errorf("missing field for %s", s)
	}
	switch op {
	case "sum", "min", "max", "avg", "median", "stddev", "frequency", "unique", "null_rate", "missing_rate":
	case "histogram":
		i := strings.LastIndex(k, ":")
		if i <= 0 {
			return a, fmt.Errorf("use histogram:field:width")
		}
		a.key = k[:i]
		a.width = rowNum(k[i+1:])
		if a.width == nil || a.width.Sign() <= 0 {
			return a, fmt.Errorf("positive histogram width required")
		}
	default:
		n, err := strconv.Atoi(strings.TrimPrefix(op, "p"))
		if err != nil || !strings.HasPrefix(op, "p") || n < 0 || n > 100 {
			return a, fmt.Errorf("invalid aggregate %s", s)
		}
		a.op = "percentile"
		a.pct = n
	}
	return a, nil
}

func (a statSpec) compute(rows []resultRow) (any, error) {
	if a.op == "count" {
		return len(rows), nil
	}
	var endpoint any
	sum, squares := new(big.Rat), new(big.Rat)
	var ordered []*big.Rat
	var counts map[string]int
	if a.op == "frequency" || a.op == "histogram" || a.op == "unique" {
		counts = map[string]int{}
	}
	n, missing, nulls := 0, 0, 0
	for _, r := range rows {
		v, ok := rowField(r, a.key)
		if !ok {
			missing++
			continue
		}
		if v == nil {
			nulls++
			continue
		}
		n++
		switch a.op {
		case "missing_rate", "null_rate":
		case "frequency", "unique":
			key := fmt.Sprint(v)
			if a.op == "unique" {
				b, _ := json.Marshal(v)
				key = string(b)
			}
			counts[key]++
		case "max", "min":
			if endpoint == nil || a.op == "min" && rowCmp(v, endpoint) < 0 || a.op == "max" && rowCmp(v, endpoint) > 0 {
				endpoint = v
			}
		default:
			x := rowNum(v)
			if x == nil {
				return nil, fmt.Errorf("%s needs numeric values", a.label)
			}
			switch a.op {
			case "median", "percentile":
				ordered = append(ordered, x)
			case "histogram":
				units := new(big.Rat).Quo(x, a.width)
				floor := new(big.Int).Div(units.Num(), units.Denom())
				lower := new(big.Rat).Mul(new(big.Rat).SetInt(floor), a.width)
				counts[decimal(lower)]++
			default:
				sum.Add(sum, x)
				if a.op == "stddev" {
					squares.Add(squares, x.Mul(x, x))
				}
			}
		}
	}
	switch a.op {
	case "unique":
		return len(counts), nil
	case "frequency", "histogram":
		return counts, nil
	case "missing_rate", "null_rate":
		if len(rows) == 0 {
			return nil, nil
		}
		if a.op == "null_rate" {
			missing = nulls
		}
		return float64(missing) / float64(len(rows)), nil
	}
	if n == 0 {
		return nil, nil
	}
	switch a.op {
	case "sum":
		return decimal(sum), nil
	case "avg":
		return decimal(sum.Quo(sum, big.NewRat(int64(n), 1))), nil
	case "stddev":
		factor := big.NewRat(int64(n), 1)
		mean := sum.Quo(sum, factor)
		variance := squares.Quo(squares, factor)
		variance.Sub(variance, mean.Mul(mean, mean))
		f := new(big.Float).SetPrec(128).SetRat(variance)
		return f.Sqrt(f).Text('g', 18), nil
	case "median", "percentile":
		sort.Slice(ordered, func(i, j int) bool { return ordered[i].Cmp(ordered[j]) < 0 })
		if a.op == "percentile" {
			return decimal(ordered[max(0, (a.pct*n+99)/100-1)]), nil
		}
		mid := new(big.Rat).Add(ordered[(n-1)/2], ordered[n/2])
		return decimal(mid.Quo(mid, big.NewRat(2, 1))), nil
	default:
		return endpoint, nil
	}
}
func (q ResultOptions) group(rows []resultRow) ([]resultRow, error) {
	if len(q.Aggregate) == 0 && len(q.GroupBy) == 0 {
		return rows, nil
	}
	if len(q.Aggregate) == 0 {
		q.Aggregate = []string{"count"}
	}
	used := map[string]bool{}
	for _, k := range q.GroupBy {
		used[k] = true
	}
	specs := make([]statSpec, 0, len(q.Aggregate))
	for _, s := range q.Aggregate {
		if used[s] {
			return nil, fmt.Errorf("duplicate group column %s", s)
		}
		used[s] = true
		a, err := parseStat(s)
		if err != nil {
			return nil, err
		}
		specs = append(specs, a)
	}
	var groups [][]resultRow
	if len(q.GroupBy) == 0 {
		groups = append(groups, rows)
	} else {
		indexes := map[string]int{}
		for _, r := range rows {
			k := rowKey(r, q.GroupBy)
			i, ok := indexes[k]
			if !ok {
				i = len(groups)
				indexes[k] = i
				groups = append(groups, nil)
			}
			groups[i] = append(groups[i], r)
		}
	}
	out := make([]resultRow, 0, len(groups))
	budget := maxViewBytes
	for _, group := range groups {
		r := resultRow{}
		if len(group) > 0 {
			r = rowProject(group[0], q.GroupBy)
		}
		for _, spec := range specs {
			val, err := spec.compute(group)
			if err != nil {
				return nil, err
			}
			r[spec.label] = val
		}
		b, _ := json.Marshal(r)
		budget -= len(b)
		if budget < 0 {
			return nil, fmt.Errorf("aggregate output exceeds 8 MiB")
		}
		out = append(out, r)
	}
	return out, nil
}
