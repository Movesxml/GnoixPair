package plist

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
	"unicode/utf16"
)

var appleEpoch = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)

const maxBPlistDepth = 128

type bplistDecoder struct {
	data              []byte
	offsetIntSize     int
	objectRefSize     int
	numObjects        uint64
	topObject         uint64
	offsetTableOffset uint64
	offsets           []uint64
	inProgress        map[uint64]bool
}

// DecodeBinary parses an Apple "bplist00" binary PropertyList.
func DecodeBinary(data []byte) (any, error) {
	if len(data) < 40 {
		return nil, errors.New("bplist: data too short")
	}
	if string(data[:8]) != "bplist00" {
		return nil, errors.New("bplist: invalid magic header")
	}

	trailer := data[len(data)-32:]
	offsetIntSize := int(trailer[6])
	objectRefSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if offsetIntSize < 1 || offsetIntSize > 8 {
		return nil, fmt.Errorf("bplist: invalid offsetIntSize %d", offsetIntSize)
	}
	if objectRefSize < 1 || objectRefSize > 8 {
		return nil, fmt.Errorf("bplist: invalid objectRefSize %d", objectRefSize)
	}
	if numObjects == 0 || topObject >= numObjects {
		return nil, fmt.Errorf("bplist: invalid object count %d / top %d", numObjects, topObject)
	}
	dataLimit := uint64(len(data) - 32)
	if offsetTableOffset < 8 || offsetTableOffset >= dataLimit {
		return nil, fmt.Errorf("bplist: invalid offsetTableOffset %d", offsetTableOffset)
	}
	tableBytes := numObjects * uint64(offsetIntSize)
	if offsetTableOffset+tableBytes > dataLimit {
		return nil, errors.New("bplist: offset table exceeds file bounds")
	}

	offsets := make([]uint64, numObjects)
	for i := uint64(0); i < numObjects; i++ {
		pos := offsetTableOffset + i*uint64(offsetIntSize)
		offsets[i] = readUintBE(data[pos : pos+uint64(offsetIntSize)])
		if offsets[i] < 8 || offsets[i] >= offsetTableOffset {
			return nil, fmt.Errorf("bplist: object %d offset %d out of range", i, offsets[i])
		}
	}

	d := &bplistDecoder{
		data:              data,
		offsetIntSize:     offsetIntSize,
		objectRefSize:     objectRefSize,
		numObjects:        numObjects,
		topObject:         topObject,
		offsetTableOffset: offsetTableOffset,
		offsets:           offsets,
		inProgress:        make(map[uint64]bool),
	}
	return d.decodeObject(topObject, 0)
}

func readUintBE(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func (d *bplistDecoder) readLength(pos uint64, lowNibble byte) (uint64, uint64, error) {
	if lowNibble != 0x0f {
		return uint64(lowNibble), pos, nil
	}
	if pos >= d.offsetTableOffset {
		return 0, 0, errors.New("bplist: truncated extended length marker")
	}
	marker := d.data[pos]
	if (marker & 0xf0) != 0x10 {
		return 0, 0, fmt.Errorf("bplist: invalid extended length marker 0x%02x", marker)
	}
	nBytes := uint64(1) << (marker & 0x0f)
	if nBytes > 8 || pos+1+nBytes > d.offsetTableOffset {
		return 0, 0, errors.New("bplist: invalid extended length size")
	}
	length := readUintBE(d.data[pos+1 : pos+1+nBytes])
	return length, pos + 1 + nBytes, nil
}

func (d *bplistDecoder) decodeObject(index uint64, depth int) (any, error) {
	if depth > maxBPlistDepth {
		return nil, errors.New("bplist: maximum nesting depth exceeded")
	}
	if index >= d.numObjects {
		return nil, fmt.Errorf("bplist: object ref %d out of range", index)
	}
	if d.inProgress[index] {
		return nil, fmt.Errorf("bplist: cyclic reference at object %d", index)
	}
	d.inProgress[index] = true
	defer delete(d.inProgress, index)

	off := d.offsets[index]
	marker := d.data[off]
	hi := marker & 0xf0
	lo := marker & 0x0f
	pos := off + 1

	switch hi {
	case 0x00:
		switch marker {
		case 0x00:
			return nil, nil
		case 0x08:
			return false, nil
		case 0x09:
			return true, nil
		default:
			return nil, fmt.Errorf("bplist: unsupported singleton marker 0x%02x", marker)
		}

	case 0x10: // integer
		nBytes := uint64(1) << lo
		if nBytes > 16 || pos+nBytes > d.offsetTableOffset {
			return nil, fmt.Errorf("bplist: invalid integer byte width %d", nBytes)
		}
		raw := d.data[pos : pos+nBytes]
		if nBytes == 16 {
			return int64(binary.BigEndian.Uint64(raw[8:16])), nil
		}
		v := readUintBE(raw)
		if nBytes == 8 {
			return int64(v), nil
		}
		return int64(v), nil

	case 0x20: // real
		nBytes := uint64(1) << lo
		if pos+nBytes > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated real")
		}
		switch nBytes {
		case 4:
			return float64(math.Float32frombits(binary.BigEndian.Uint32(d.data[pos : pos+4]))), nil
		case 8:
			return math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8])), nil
		default:
			return nil, fmt.Errorf("bplist: unsupported real size %d", nBytes)
		}

	case 0x30: // date
		if marker != 0x33 || pos+8 > d.offsetTableOffset {
			return nil, fmt.Errorf("bplist: invalid date marker 0x%02x", marker)
		}
		secs := math.Float64frombits(binary.BigEndian.Uint64(d.data[pos : pos+8]))
		return appleEpoch.Add(time.Duration(secs * float64(time.Second))), nil

	case 0x40: // data
		length, nextPos, err := d.readLength(pos, lo)
		if err != nil {
			return nil, err
		}
		if nextPos+length > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated data object")
		}
		out := make([]byte, length)
		copy(out, d.data[nextPos:nextPos+length])
		return out, nil

	case 0x50: // ASCII string
		length, nextPos, err := d.readLength(pos, lo)
		if err != nil {
			return nil, err
		}
		if nextPos+length > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated ascii string")
		}
		return string(d.data[nextPos : nextPos+length]), nil

	case 0x60: // UTF-16BE string
		charCount, nextPos, err := d.readLength(pos, lo)
		if err != nil {
			return nil, err
		}
		byteLen := charCount * 2
		if nextPos+byteLen > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated utf16 string")
		}
		units := make([]uint16, charCount)
		for i := uint64(0); i < charCount; i++ {
			units[i] = binary.BigEndian.Uint16(d.data[nextPos+i*2 : nextPos+i*2+2])
		}
		return string(utf16.Decode(units)), nil

	case 0x80: // UID
		nBytes := uint64(lo) + 1
		if nBytes > 8 || pos+nBytes > d.offsetTableOffset {
			return nil, errors.New("bplist: invalid UID")
		}
		return readUintBE(d.data[pos : pos+nBytes]), nil

	case 0xA0: // array
		count, nextPos, err := d.readLength(pos, lo)
		if err != nil {
			return nil, err
		}
		refWidth := uint64(d.objectRefSize)
		if nextPos+count*refWidth > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated array refs")
		}
		arr := make([]any, count)
		for i := uint64(0); i < count; i++ {
			ref := readUintBE(d.data[nextPos+i*refWidth : nextPos+(i+1)*refWidth])
			val, err := d.decodeObject(ref, depth+1)
			if err != nil {
				return nil, err
			}
			arr[i] = val
		}
		return arr, nil

	case 0xD0: // dict
		count, nextPos, err := d.readLength(pos, lo)
		if err != nil {
			return nil, err
		}
		refWidth := uint64(d.objectRefSize)
		totalRefs := count * 2 * refWidth
		if nextPos+totalRefs > d.offsetTableOffset {
			return nil, errors.New("bplist: truncated dict refs")
		}
		dict := make(map[string]any, count)
		for i := uint64(0); i < count; i++ {
			kRef := readUintBE(d.data[nextPos+i*refWidth : nextPos+(i+1)*refWidth])
			vPos := nextPos + (count+i)*refWidth
			vRef := readUintBE(d.data[vPos : vPos+refWidth])
			kVal, err := d.decodeObject(kRef, depth+1)
			if err != nil {
				return nil, err
			}
			keyStr, ok := kVal.(string)
			if !ok {
				return nil, fmt.Errorf("bplist: dict key is %T, expected string", kVal)
			}
			vVal, err := d.decodeObject(vRef, depth+1)
			if err != nil {
				return nil, err
			}
			dict[keyStr] = vVal
		}
		return dict, nil

	default:
		return nil, fmt.Errorf("bplist: unsupported object marker 0x%02x", marker)
	}
}
