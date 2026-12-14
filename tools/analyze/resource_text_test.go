package analyze

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func localizedImage(title string) []byte {
	le := binary.LittleEndian
	return syntheticPE(0x8664, 2, 512, func(b []byte) {
		for j := 0; j < 2; j++ {
			p := j * 24
			le.PutUint16(b[p+14:], 1)
			le.PutUint32(b[p+20:], 0x80000000+uint32(p+24))
		}
		le.PutUint32(b[16:], 5)
		le.PutUint32(b[40:], 1)
		le.PutUint16(b[62:], 2)
		for i, lang := range []uint32{1033, 1042} {
			off := 144 + i*128
			le.PutUint32(b[64+8*i:], lang)
			le.PutUint32(b[68+8*i:], uint32(80+i*16))
			le.PutUint32(b[80+16*i:], uint32(0x1000+off))
			str := title
			if i == 1 {
				str = ""
			}
			data := append(make([]byte, 22), encodeUTF16LE(str+"\x00")...)
			if i == 0 {
				le.PutUint16(data[8:], 1)
				for len(data)%4 != 0 {
					data = append(data, 0)
				}
				start := len(data)
				data = append(data, make([]byte, 20)...)
				le.PutUint16(data[start+16:], 7)
				data = append(data, encodeUTF16LE(title+"\x00\x00")...)
			}
			copy(b[off:], data)
			le.PutUint32(b[84+16*i:], uint32(len(data)))
		}
	})
}
func TestResourceLabels(t *testing.T) {
	img := localizedImage("Open")
	path := rangeFixture(t, img)
	overview := jsonAnalysis(t, AnalyzeInput{Operation: "identify", FilePath: path})
	if overview.Total != 1 || !strings.Contains(string(overview.Rows[0]), `"languages":["1033","1042"]`) {
		t.Fatal(overview)
	}
	in := AnalyzeInput{Operation: "pe_info", FilePath: path, PEOptions: []string{"translations"}}
	page := jsonAnalysis(t, in)
	var rows strings.Builder
	for _, r := range page.Rows {
		rows.Write(r)
	}
	for _, key := range []string{"duplicate_of", `"status":"missing"`, `"status":"empty"`, "RT_DIALOG/1/1033/control/7"} {
		if !strings.Contains(rows.String(), key) {
			t.Fatal(key, rows.String())
		}
	}
	in.Operation = "bin_diff"
	in.FilePathB = rangeFixture(t, localizedImage("Save"))
	diff := jsonAnalysis(t, in)
	if diff.Total != 2 {
		t.Fatal(diff)
	}
	binary.LittleEndian.PutUint32(img[0x200+100:], 4)
	in.Operation = "pe_info"
	in.FilePath = rangeFixture(t, img)
	in.FilePathB = ""
	bad := jsonAnalysis(t, in)
	if !bad.Partial || bad.Total != 3 {
		t.Fatal(bad)
	}
}
func TestTextFormats(t *testing.T) {
	le := binary.LittleEndian
	block := make([]byte, 36)
	le.PutUint16(block, 2)
	copy(block[2:], encodeUTF16LE("제목"))
	menu := make([]byte, 8)
	le.PutUint16(menu[4:], 128)
	menu = append(menu, encodeUTF16LE("Exit\x00")...)
	msg := make([]byte, 24)
	le.PutUint32(msg, 1)
	le.PutUint32(msg[12:], 16)
	le.PutUint16(msg[16:], 8)
	msg[20] = 0xc7
	msg[21] = 0xd1
	for _, test := range []struct {
		kind string
		data []byte
		want string
	}{
		{"RT_STRING", block, "제목"}, {"RT_MENU", menu, "Exit"}, {"RT_MESSAGETABLE", msg, "한"}, {"RT_MANIFEST", bytes.Join([][]byte{{255, 254}, encodeUTF16LE("<assembly/>")}, nil), "<assembly/>"},
	} {
		labels, err := extractLabels(resourceEntry{typeName: test.kind, name: "1", lang: "1042"}, test.data)
		if err != nil || len(labels) == 0 || labels[0].value != test.want {
			t.Fatal(test.kind, labels, err)
		}
	}
}
