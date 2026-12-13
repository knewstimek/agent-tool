package calc

import (
	"strings"
	"testing"
)

func TestCalculate(t *testing.T) {
	for expr, want := range map[string]string{
		"0x7FFC3D450000 + 0x1ADD738":      "0x7FFC3EF2D738",
		"0x7FFC3EEFD738 - 0x7FFC3EF2D738": "-0x30000 (-196608)",
		"0xffffffffffffffff + 1":          "0x10000000000000000 (18446744073709551616)",
		"010 + 2 * 3 << 1":                "0x20 (32)",
		"(~0 & 0xff) ^ 3 | 1":             "0xFD (253)",
		"-7 / 2":                          "-0x3 (-3)",
		"9 % 4\r\n0xFF >> 4":              "0x1 (1)\n0xFF >> 4 = 0xF (15)",
	} {
		got, err := calculate(expr)
		if err != nil || !strings.Contains(got, " = "+want) {
			t.Errorf("%q: got %q, %v, want %s", expr, got, err, want)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, expr := range []string{"", "1/0", "1%0", "(1", "2)", "0x", "1+", "1 << -1", "1 << 256", "3 << 255", "a()", "1\n2 xyz", strings.Repeat("-", 100) + "1", strings.Repeat("1\n", 65)} {
		if _, err := calculate(expr); err == nil {
			t.Errorf("accepted %q", expr)
		}
	}
}
