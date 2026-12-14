package analyze

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

type DerivedColumn struct {
	Name string        `json:"name"`
	Op   string        `json:"op"`
	Args []string      `json:"args" jsonschema:"Paths or =literal. See analyze/calculations."`
	When *RowCondition `json:"when,omitempty"`
}

func decimal(n *big.Rat) string {
	if n.IsInt() {
		return n.Num().String()
	}
	scale := max(18, n.Denom().BitLen())
	return strings.TrimRight(strings.TrimRight(n.FloatString(scale), "0"), ".")
}

func displayTime(value, unit, source, display string) (string, error) {
	if display == "" || display == "Local" {
		return "", fmt.Errorf("explicit display timezone required")
	}
	zone, err := time.LoadLocation(display)
	if err != nil {
		return "", err
	}
	var instant time.Time
	switch unit {
	case "rfc3339":
		if source != "offset" {
			return "", fmt.Errorf("rfc3339 requires source offset")
		}
		instant, err = time.Parse(time.RFC3339Nano, value)
	case "wall":
		if source == "" || source == "Local" {
			return "", fmt.Errorf("wall time requires source timezone")
		}
		loc, e := time.LoadLocation(source)
		if e != nil {
			return "", e
		}
		const layout = "2006-01-02 15:04:05"
		instant, err = time.ParseInLocation(layout, value, loc)
		if err == nil {
			if instant.Format(layout) != value {
				return "", fmt.Errorf("nonexistent local time")
			}
			_, offset := instant.Zone()
			for _, dir := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
				_, other := instant.Add(dir).Zone()
				if other != offset && instant.Add(time.Duration(offset-other)*time.Second).Format(layout) == value {
					return "", fmt.Errorf("ambiguous local time, supply rfc3339 with offset")
				}
			}
		}
	case "unix_s", "unix_ms", "unix_us", "unix_ns":
		if source != "UTC" {
			return "", fmt.Errorf("Unix timestamps require UTC")
		}
		n, e := strconv.ParseInt(value, 10, 64)
		if e != nil {
			return "", e
		}
		switch unit {
		case "unix_s":
			instant = time.Unix(n, 0)
		case "unix_ms":
			instant = time.UnixMilli(n)
		case "unix_us":
			instant = time.UnixMicro(n)
		case "unix_ns":
			instant = time.Unix(0, n)
		}
	default:
		return "", fmt.Errorf("specify unix_s, unix_ms, unix_us, unix_ns, wall or rfc3339")
	}
	if err != nil {
		return "", err
	}
	local := instant.UTC().In(zone)
	if local.Year() < 1 || local.Year() > 9999 {
		return "", fmt.Errorf("outside calendar range")
	}
	return local.Format(time.RFC3339Nano), nil
}
func fieldArg(row resultRow, arg string) any {
	if strings.HasPrefix(arg, "=") {
		return arg[1:]
	}
	val, _ := rowField(row, arg)
	return val
}
func (d DerivedColumn) evaluate(row resultRow) (any, error) {
	args := d.Args
	if d.Op == "if" {
		if d.When == nil || len(args) != 2 {
			return nil, fmt.Errorf("if needs when and two arguments")
		}
		if d.When.match(row) {
			return fieldArg(row, args[0]), nil
		}
		return fieldArg(row, args[1]), nil
	}
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = fieldArg(row, a)
		if vals[i] == nil {
			return nil, nil
		}
	}
	switch d.Op {
	case "add", "sub", "mul", "div":
		if len(vals) != 2 {
			return nil, fmt.Errorf("expected two numbers")
		}
		x, y := rowNum(vals[0]), rowNum(vals[1])
		if x == nil || y == nil {
			return nil, fmt.Errorf("numeric inputs required")
		}
		switch d.Op {
		case "add":
			x.Add(x, y)
		case "sub":
			x.Sub(x, y)
		case "mul":
			x.Mul(x, y)
		case "div":
			if y.Sign() == 0 {
				return nil, fmt.Errorf("division by zero")
			}
			x.Quo(x, y)
		}
		return decimal(x), nil
	case "convert":
		if len(vals) != 3 {
			return nil, fmt.Errorf("convert needs value, source and target units")
		}
		x := rowNum(vals[0])
		if x == nil {
			return nil, fmt.Errorf("numeric input required")
		}
		for _, units := range []map[string]int64{{"B": 1, "KiB": 1024, "MiB": 1 << 20, "GiB": 1 << 30, "KB": 1000, "MB": 1000000, "GB": 1000000000}, {"ns": 1, "us": 1000, "ms": 1000000, "s": 1000000000, "min": 60e9, "h": 3600e9}} {
			a, b := units[fmt.Sprint(vals[1])], units[fmt.Sprint(vals[2])]
			if a > 0 && b > 0 {
				return decimal(x.Mul(x, big.NewRat(a, b))), nil
			}
		}
		return nil, fmt.Errorf("unknown or incompatible units")
	case "concat":
		var out strings.Builder
		for _, val := range vals {
			out.WriteString(fmt.Sprint(val))
			if out.Len() > hardAnalyzeOutputChars {
				return nil, fmt.Errorf("derived text too long")
			}
		}
		return out.String(), nil
	case "slice":
		if len(vals) != 3 {
			return nil, fmt.Errorf("slice needs value, start and end")
		}
		text := []rune(fmt.Sprint(vals[0]))
		start, a := strconv.Atoi(fmt.Sprint(vals[1]))
		end, b := strconv.Atoi(fmt.Sprint(vals[2]))
		if a != nil || b != nil || start < 0 || end < start || end > len(text) {
			return nil, fmt.Errorf("invalid character bounds")
		}
		return string(text[start:end]), nil
	case "time":
		if len(vals) != 4 {
			return nil, fmt.Errorf("time needs value, unit, source and display zone")
		}
		return displayTime(fmt.Sprint(vals[0]), fmt.Sprint(vals[1]), fmt.Sprint(vals[2]), fmt.Sprint(vals[3]))
	default:
		return nil, fmt.Errorf("unknown operation %q", d.Op)
	}
}

func (q ResultOptions) derive(rows []resultRow) error {
	budget := maxViewBytes
	for _, d := range q.Derive {
		if d.Name == "" || len(d.Name) > 128 || strings.Contains(d.Name, ".") || len(d.Args) == 0 || len(d.Args) > 16 {
			return fmt.Errorf("derive needs a simple name and 1-16 arguments")
		}
		if d.When != nil {
			switch d.When.Op {
			case "eq", "ne", "lt", "le", "gt", "ge", "contains", "exists", "missing":
			default:
				return fmt.Errorf("invalid condition")
			}
		}
		for i, row := range rows {
			if _, ok := row[d.Name]; ok {
				return fmt.Errorf("duplicate column %s", d.Name)
			}
			v, err := d.evaluate(row)
			if err != nil {
				return fmt.Errorf("row %d column %s: %w", i, d.Name, err)
			}
			budget -= len(d.Name) + len(fmt.Sprint(v))
			if budget < 0 {
				return fmt.Errorf("derived columns exceed 8 MiB")
			}
			row[d.Name] = v
		}
	}
	return nil
}
