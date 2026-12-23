package plist

import (
	"bytes"
	"encoding/binary"
	"os/exec"
	"runtime"
	"testing"
)

func TestXMLRoundTrip(t *testing.T) {
	input := map[string]any{
		"HostID":          "11111111-2222-3333-4444-555555555555",
		"Special":         `a < b & c > "d"`,
		"EnableSession":   true,
		"Disabled":        false,
		"Number":          int64(62078),
		"HostCertificate": []byte("-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n"),
		"Nested": map[string]any{
			"List": []any{"one", "two", int64(3)},
		},
	}

	encoded, err := EncodeXML(input)
	if err != nil {
		t.Fatalf("EncodeXML failed: %v", err)
	}
	decoded, err := Decode(encoded)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T", decoded)
	}
	if m["HostID"] != input["HostID"] {
		t.Fatalf("HostID mismatch: %v", m["HostID"])
	}
	if m["Special"] != input["Special"] {
		t.Fatalf("Special mismatch: %v", m["Special"])
	}
	if m["EnableSession"] != true || m["Disabled"] != false {
		t.Fatalf("bool mismatch: %v %v", m["EnableSession"], m["Disabled"])
	}
	if m["Number"] != int64(62078) {
		t.Fatalf("Number mismatch: %v", m["Number"])
	}
	if !bytes.Equal(m["HostCertificate"].([]byte), input["HostCertificate"].([]byte)) {
		t.Fatalf("HostCertificate bytes mismatch")
	}
	nested := m["Nested"].(map[string]any)
	list := nested["List"].([]any)
	if len(list) != 3 || list[0] != "one" || list[2] != int64(3) {
		t.Fatalf("nested list mismatch: %#v", list)
	}
}

func TestDecodeBinaryFixture(t *testing.T) {
	// Hand-built bplist00 representing {"A": "hello", "B": true}
	// Objects: 0=dict(2){1:2, 3:4}, 1="A", 2="hello", 3="B", 4=true
	var buf bytes.Buffer
	buf.WriteString("bplist00")
	offsets := make([]byte, 5)

	offsets[0] = byte(buf.Len())
	buf.Write([]byte{0xD2, 1, 3, 2, 4}) // dict of 2: keys=[1,3], vals=[2,4]

	offsets[1] = byte(buf.Len())
	buf.Write([]byte{0x51, 'A'})

	offsets[2] = byte(buf.Len())
	buf.Write([]byte{0x55, 'h', 'e', 'l', 'l', 'o'})

	offsets[3] = byte(buf.Len())
	buf.Write([]byte{0x51, 'B'})

	offsets[4] = byte(buf.Len())
	buf.Write([]byte{0x09}) // true

	offsetTableOffset := uint64(buf.Len())
	buf.Write(offsets)

	var trailer [32]byte
	trailer[6] = 1 // offsetIntSize
	trailer[7] = 1 // objectRefSize
	binary.BigEndian.PutUint64(trailer[8:16], 5)
	binary.BigEndian.PutUint64(trailer[16:24], 0)
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOffset)
	buf.Write(trailer[:])

	decoded, err := Decode(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeBinary failed: %v", err)
	}
	m, ok := decoded.(map[string]any)
	if !ok {
		t.Fatalf("expected map, got %T", decoded)
	}
	if m["A"] != "hello" || m["B"] != true {
		t.Fatalf("unexpected decoded map: %#v", m)
	}
}

func TestDecodeBinaryViaPlutilIfAvailable(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("plutil only on macOS")
	}
	input := map[string]any{
		"HostID":          "TEST-HOST-ID",
		"SystemBUID":      "TEST-BUID",
		"HostCertificate": []byte{0x01, 0x02, 0x03, 0x04, 0x05},
		"Unicode":         "中文设备名称",
		"Port":            int64(62078),
		"OK":              true,
	}
	xmlData, err := EncodeXML(input)
	if err != nil {
		t.Fatalf("EncodeXML failed: %v", err)
	}
	cmd := exec.Command("plutil", "-convert", "binary1", "-o", "-", "-")
	cmd.Stdin = bytes.NewReader(xmlData)
	binData, err := cmd.Output()
	if err != nil {
		t.Skipf("plutil failed: %v", err)
	}

	decoded, err := Decode(binData)
	if err != nil {
		t.Fatalf("Decode plutil binary1 failed: %v", err)
	}
	m := decoded.(map[string]any)
	if m["HostID"] != "TEST-HOST-ID" || m["Unicode"] != "中文设备名称" || m["Port"] != int64(62078) || m["OK"] != true {
		t.Fatalf("mismatch from plutil binary1: %#v", m)
	}
	if !bytes.Equal(m["HostCertificate"].([]byte), []byte{0x01, 0x02, 0x03, 0x04, 0x05}) {
		t.Fatalf("HostCertificate bytes mismatch")
	}
}
