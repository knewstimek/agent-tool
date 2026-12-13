package calc

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"agent-tool/common"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Input struct {
	Expression string `json:"expression" jsonschema:"Decimal or 0x hex integers with () + - * / % ~ & ^ | << >> (C precedence). One expression per line."`
}

type Output struct {
	Result string `json:"result"`
}

func Register(server *mcp.Server) {
	common.SafeAddTool(server, &mcp.Tool{Name: "calc", Description: "Always use calc for address and offset arithmetic. Returns exact hex and decimal results up to 256 bits without wrapping. Division truncates toward zero."}, Handle)
}

func Handle(_ context.Context, _ *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, Output, error) {
	s, err := calculate(in.Expression)
	if err != nil {
		s = err.Error()
	}
	return &mcp.CallToolResult{IsError: err != nil, Content: []mcp.Content{&mcp.TextContent{Text: s}}}, Output{Result: s}, nil
}

func calculate(input string) (string, error) {
	if len(input) > 4096 {
		return "", fmt.Errorf("maximum input is 4096 bytes")
	}
	var lines []string
	for i, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(lines) >= 64 {
			return "", fmt.Errorf("maximum 64 expressions")
		}
		p := parser{rest: line}
		v, err := p.expr(1, 0)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", i+1, err)
		}
		if p.rest != "" {
			return "", fmt.Errorf("line %d: unexpected input %.20q", i+1, p.rest)
		}
		lines = append(lines, fmt.Sprintf("%s = %s (%d)", line, strings.Replace(fmt.Sprintf("%#X", v), "0X", "0x", 1), v))
	}
	if len(lines) == 0 {
		return "", fmt.Errorf("expression required")
	}
	return strings.Join(lines, "\n"), nil
}

type parser struct{ rest string }

func (p *parser) take(s string) bool {
	if !strings.HasPrefix(p.rest, s) {
		return false
	}
	p.rest = strings.TrimSpace(p.rest[len(s):])
	return true
}

var precedence = map[string]int{"|": 1, "^": 2, "&": 3, "<<": 4, ">>": 4, "+": 5, "-": 5, "*": 6, "/": 6, "%": 6}

func (p *parser) expr(minPrec, depth int) (*big.Int, error) {
	if depth > 64 {
		return nil, fmt.Errorf("expression too deeply nested")
	}
	var v *big.Int
	var err error
	switch {
	case p.take("("):
		v, err = p.expr(1, depth+1)
		if err != nil {
			return nil, err
		}
		if !p.take(")") {
			return nil, fmt.Errorf("missing )")
		}
	case p.rest != "" && strings.ContainsAny(p.rest[:1], "+-~"):
		op := p.rest[:1]
		p.take(op)
		v, err = p.expr(7, depth+1)
		if err != nil {
			return nil, err
		}
		if op == "-" {
			v.Neg(v)
		} else if op == "~" {
			v.Not(v)
		}
	default:
		base := 10
		digits := "0123456789"
		if strings.HasPrefix(p.rest, "0x") || strings.HasPrefix(p.rest, "0X") {
			p.rest = p.rest[2:]
			base = 16
			digits += "abcdefABCDEF"
		}
		n := 0
		for n < len(p.rest) && strings.IndexByte(digits, p.rest[n]) >= 0 {
			n++
		}
		if n == 0 {
			return nil, fmt.Errorf("expected integer")
		}
		v, _ = new(big.Int).SetString(p.rest[:n], base)
		p.take(p.rest[:n])
	}
	for {
		if v.BitLen() > 256 {
			return nil, fmt.Errorf("value exceeds 256 bits")
		}
		if p.rest == "" {
			break
		}
		op := p.rest[:1]
		if strings.HasPrefix(p.rest, "<<") || strings.HasPrefix(p.rest, ">>") {
			op = p.rest[:2]
		}
		prec := precedence[op]
		if prec < minPrec {
			break
		}
		p.take(op)
		r, err := p.expr(prec+1, depth+1)
		if err != nil {
			return nil, err
		}
		switch op {
		case "+":
			v.Add(v, r)
		case "-":
			v.Sub(v, r)
		case "*":
			v.Mul(v, r)
		case "/", "%":
			if r.Sign() == 0 {
				return nil, fmt.Errorf("division by zero")
			}
			if op == "/" {
				v.Quo(v, r)
			} else {
				v.Rem(v, r)
			}
		case "&":
			v.And(v, r)
		case "|":
			v.Or(v, r)
		case "^":
			v.Xor(v, r)
		case "<<", ">>":
			if !r.IsUint64() || r.Uint64() > 255 {
				return nil, fmt.Errorf("shift must be 0..255")
			}
			shift := uint(r.Uint64())
			if op == "<<" {
				v.Lsh(v, shift)
			} else {
				v.Rsh(v, shift)
			}
		}
	}
	return v, nil
}
