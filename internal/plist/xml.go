package plist

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

const xmlPlistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`

// Decode auto-detects binary plist ("bplist00") vs XML plist and decodes it.
func Decode(data []byte) (any, error) {
	if len(data) >= 8 && string(data[:8]) == "bplist00" {
		return DecodeBinary(data)
	}
	return DecodeXML(data)
}

// EncodeXML encodes a Go value (map[string]any, []any, string, []byte, ints, float64, bool, time.Time)
// as a canonical UTF-8 XML PropertyList.
func EncodeXML(v any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(xmlPlistHeader)
	if err := encodeXMLValue(&buf, v, 0); err != nil {
		return nil, err
	}
	buf.WriteString("</plist>\n")
	return buf.Bytes(), nil
}

func writeIndent(buf *bytes.Buffer, depth int) {
	for i := 0; i < depth; i++ {
		buf.WriteByte('\t')
	}
}

func escapeXMLText(buf *bytes.Buffer, s string) {
	_ = xml.EscapeText(buf, []byte(s))
}

func encodeXMLValue(buf *bytes.Buffer, v any, depth int) error {
	switch val := v.(type) {
	case nil:
		return errors.New("plist: nil value is not supported")
	case bool:
		writeIndent(buf, depth)
		if val {
			buf.WriteString("<true/>\n")
		} else {
			buf.WriteString("<false/>\n")
		}
	case string:
		writeIndent(buf, depth)
		buf.WriteString("<string>")
		escapeXMLText(buf, val)
		buf.WriteString("</string>\n")
	case []byte:
		writeIndent(buf, depth)
		buf.WriteString("<data>\n")
		encoded := base64.StdEncoding.EncodeToString(val)
		for len(encoded) > 0 {
			n := len(encoded)
			if n > 68 {
				n = 68
			}
			writeIndent(buf, depth)
			buf.WriteString(encoded[:n])
			buf.WriteByte('\n')
			encoded = encoded[n:]
		}
		writeIndent(buf, depth)
		buf.WriteString("</data>\n")
	case int:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case int32:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case int64:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case uint:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case uint16:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case uint32:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case uint64:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<integer>%d</integer>\n", val)
	case float32:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<real>%s</real>\n", strconv.FormatFloat(float64(val), 'g', -1, 32))
	case float64:
		writeIndent(buf, depth)
		fmt.Fprintf(buf, "<real>%s</real>\n", strconv.FormatFloat(val, 'g', -1, 64))
	case time.Time:
		writeIndent(buf, depth)
		buf.WriteString("<date>")
		buf.WriteString(val.UTC().Format(time.RFC3339))
		buf.WriteString("</date>\n")
	case []any:
		writeIndent(buf, depth)
		if len(val) == 0 {
			buf.WriteString("<array/>\n")
			return nil
		}
		buf.WriteString("<array>\n")
		for _, item := range val {
			if err := encodeXMLValue(buf, item, depth+1); err != nil {
				return err
			}
		}
		writeIndent(buf, depth)
		buf.WriteString("</array>\n")
	case []string:
		items := make([]any, len(val))
		for i, s := range val {
			items[i] = s
		}
		return encodeXMLValue(buf, items, depth)
	case map[string]any:
		writeIndent(buf, depth)
		if len(val) == 0 {
			buf.WriteString("<dict/>\n")
			return nil
		}
		buf.WriteString("<dict>\n")
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if val[k] == nil {
				continue
			}
			writeIndent(buf, depth+1)
			buf.WriteString("<key>")
			escapeXMLText(buf, k)
			buf.WriteString("</key>\n")
			if err := encodeXMLValue(buf, val[k], depth+1); err != nil {
				return err
			}
		}
		writeIndent(buf, depth)
		buf.WriteString("</dict>\n")
	default:
		return fmt.Errorf("plist: unsupported value type %T", v)
	}
	return nil
}

// DecodeXML parses an XML PropertyList into Go native types.
func DecodeXML(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false

	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("plist: empty XML document")
			}
			return nil, fmt.Errorf("plist: XML parse error: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "plist" {
			return decodeXMLPlistRoot(dec)
		}
		return decodeXMLValue(dec, start.Name.Local)
	}
}

func decodeXMLPlistRoot(dec *xml.Decoder) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("plist: unexpected EOF inside <plist>")
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, err := decodeXMLValue(dec, t.Name.Local)
			if err != nil {
				return nil, err
			}
			return val, nil
		case xml.EndElement:
			if t.Name.Local == "plist" {
				return nil, errors.New("plist: empty <plist> element")
			}
		}
	}
}

func decodeXMLValue(dec *xml.Decoder, tag string) (any, error) {
	switch tag {
	case "dict":
		result := make(map[string]any)
		var pendingKey string
		hasKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("plist: unexpected error in <dict>: %w", err)
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if t.Name.Local == "key" {
					text, err := readXMLElementText(dec, "key")
					if err != nil {
						return nil, err
					}
					pendingKey = text
					hasKey = true
				} else {
					val, err := decodeXMLValue(dec, t.Name.Local)
					if err != nil {
						return nil, err
					}
					if !hasKey {
						return nil, fmt.Errorf("plist: <dict> value <%s> without preceding <key>", t.Name.Local)
					}
					result[pendingKey] = val
					hasKey = false
				}
			case xml.EndElement:
				if t.Name.Local == "dict" {
					if hasKey {
						return nil, fmt.Errorf("plist: dangling <key>%s</key> in <dict>", pendingKey)
					}
					return result, nil
				}
			}
		}

	case "array":
		result := make([]any, 0)
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("plist: unexpected error in <array>: %w", err)
			}
			switch t := tok.(type) {
			case xml.StartElement:
				val, err := decodeXMLValue(dec, t.Name.Local)
				if err != nil {
					return nil, err
				}
				result = append(result, val)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return result, nil
				}
			}
		}

	case "string":
		return readXMLElementText(dec, "string")

	case "data":
		text, err := readXMLElementText(dec, "data")
		if err != nil {
			return nil, err
		}
		cleaned := stripWhitespace(text)
		if cleaned == "" {
			return []byte{}, nil
		}
		b, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			return nil, fmt.Errorf("plist: invalid base64 in <data>: %w", err)
		}
		return b, nil

	case "integer":
		text, err := readXMLElementText(dec, "integer")
		if err != nil {
			return nil, err
		}
		s := strings.TrimSpace(text)
		if i, err := strconv.ParseInt(s, 0, 64); err == nil {
			return i, nil
		}
		if u, err := strconv.ParseUint(s, 0, 64); err == nil {
			return u, nil
		}
		return nil, fmt.Errorf("plist: invalid integer %q", s)

	case "real":
		text, err := readXMLElementText(dec, "real")
		if err != nil {
			return nil, err
		}
		s := strings.TrimSpace(text)
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("plist: invalid real %q: %w", s, err)
		}
		return f, nil

	case "true":
		if _, err := readXMLElementText(dec, "true"); err != nil {
			return nil, err
		}
		return true, nil

	case "false":
		if _, err := readXMLElementText(dec, "false"); err != nil {
			return nil, err
		}
		return false, nil

	case "date":
		text, err := readXMLElementText(dec, "date")
		if err != nil {
			return nil, err
		}
		s := strings.TrimSpace(text)
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t, nil
		}
		if t, err := time.Parse("2006-01-02T15:04:05Z", s); err == nil {
			return t, nil
		}
		return s, nil

	default:
		if _, err := readXMLElementText(dec, tag); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("plist: unsupported element <%s>", tag)
	}
}

func readXMLElementText(dec *xml.Decoder, endTag string) (string, error) {
	var sb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("plist: unexpected error reading <%s>: %w", endTag, err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.EndElement:
			if t.Name.Local == endTag {
				return sb.String(), nil
			}
		case xml.StartElement:
			return "", fmt.Errorf("plist: unexpected nested <%s> inside <%s>", t.Name.Local, endTag)
		}
	}
}

func stripWhitespace(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}
