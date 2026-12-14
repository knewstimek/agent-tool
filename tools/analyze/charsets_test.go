package analyze

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestCharsetSamples(t *testing.T) {
	for _, tc := range []struct{ names, raw, want string }{
		{"cp949,euc-kr,uhc", "c7d1", "한"}, {"cp949", "8141", "갂"},
		{"shift_jis,cp932", "82a0", "あ"}, {"euc-jp", "a4a2", "あ"},
		{"gbk,gb2312,gb18030", "d6d0", "中"}, {"gb18030", "9439fc36", "😀"},
		{"big5,cp950", "a4a4", "中"}, {"windows-1250", "a3", "Ł"}, {"windows-1251", "df", "Я"},
		{"windows-1252", "80", "€"}, {"windows-1258", "d0", "Đ"}, {"windows-874", "a1", "ก"},
		{"iso-8859-1", "e9", "é"}, {"koi8-r", "e1", "А"}, {"utf-16be", "d83dde00", "😀"},
		{"utf-32le", "00f60100", "😀"}, {"utf-32be", "0001f600", "😀"},
	} {
		for _, name := range strings.Split(tc.names, ",") {
			b, _ := hex.DecodeString(tc.raw)
			c, err := newBinaryCharset(name)
			if err != nil {
				t.Error(err)
				continue
			}
			if got := c.decode(b, false); got != tc.want {
				t.Errorf("%s: %q want %q", name, got, tc.want)
			}
		}
	}
}
func TestMixedCharsetReads(t *testing.T) {
	img := syntheticPE(0x8664, 0, 0, func(b []byte) { copy(b, []byte{0xc7, 0xd1, 0, 0x82, 0xa0, 0, 0xc7, 0xd1, 0, 0xff, 0}) })
	path := rangeFixture(t, img)
	p := jsonAnalysis(t, AnalyzeInput{Operation: "strings", FilePath: path, Encoding: "cp949,cp932,euc-kr", MinLength: 1, SearchOptions: &SearchOptions{RVA: "1000", Length: 11, Scripts: []string{"Hangul", "Kana"}, Clean: true, Unique: true}})
	data := ""
	for _, row := range p.Rows {
		data += string(row)
	}
	for _, part := range []string{`"value":"한"`, `"value":"あ"`, `"rva":"0x1003"`, `"candidates":["cp949","euc-kr"]`, `"byte_length":2`, `"chars":1`, `"estimated":true`} {
		if !strings.Contains(data, part) {
			t.Fatalf("%s missing from %s", part, data)
		}
	}
	if strings.Count(data, `"value":"한"`) != 1 || strings.Contains(data, "�") {
		t.Fatal(data)
	}
	q := jsonAnalysis(t, AnalyzeInput{Operation: "pe_read", FilePath: path, Reads: []PERead{{RVA: "1000", Fields: []PEReadField{{Name: "ko", Type: "text", Encoding: "cp949", Length: 3}, {Name: "ja", Type: "text", Encoding: "cp932", Length: 3}}}}})
	if !strings.Contains(string(q.Rows[0]), `"ja":"あ","ko":"한"`) {
		t.Fatal(q)
	}
}
