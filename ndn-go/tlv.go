// Package flic implements File-Like ICN Collections (FLIC) for NDN,
// following draft-irtf-icnrg-flic-07 with the NDN-FLIC/1 TLV profile.
package flic

import (
	"fmt"
)

func putVarNumber(out []byte, v uint64) []byte {
	if v < 253 {
		return append(out, byte(v))
	}
	if v <= 0xFFFF {
		return append(out, 0xFD, byte(v>>8), byte(v))
	}
	if v <= 0xFFFFFFFF {
		return append(out, 0xFE, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	return append(out, 0xFF,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// encodeInteger encodes an INTEGER (1-8 octets, minimal big-endian).
func encodeInteger(v uint64) []byte {
	n := 1
	for n < 8 && v>>(8*n) != 0 {
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[n-1-i] = byte(v >> (8 * i))
	}
	return out
}

func decodeInteger(b []byte) (uint64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, fmt.Errorf("flic: invalid INTEGER length %d", len(b))
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v, nil
}

type tlvWriter struct {
	buf []byte
}

func (w *tlvWriter) raw(b []byte) {
	w.buf = append(w.buf, b...)
}

func (w *tlvWriter) tlv(typ uint64, value []byte) {
	w.buf = putVarNumber(w.buf, typ)
	w.buf = putVarNumber(w.buf, uint64(len(value)))
	w.buf = append(w.buf, value...)
}

func (w *tlvWriter) empty(typ uint64) {
	w.tlv(typ, nil)
}

func (w *tlvWriter) integer(typ uint64, v uint64) {
	w.tlv(typ, encodeInteger(v))
}

type tlvElement struct {
	typ   uint64
	value []byte
	raw   []byte
}

type tlvReader struct {
	buf []byte
	pos int
}

func (r *tlvReader) eof() bool {
	return r.pos >= len(r.buf)
}

func (r *tlvReader) readVarNumber() (uint64, error) {
	if r.pos >= len(r.buf) {
		return 0, fmt.Errorf("flic: truncated TLV type or length")
	}
	first := r.buf[r.pos]
	r.pos++
	if first < 0xFD {
		return uint64(first), nil
	}
	extra := 2
	if first == 0xFE {
		extra = 4
	} else if first == 0xFF {
		extra = 8
	}
	if len(r.buf)-r.pos < extra {
		return 0, fmt.Errorf("flic: truncated TLV type or length")
	}
	var v uint64
	for i := 0; i < extra; i++ {
		v = v<<8 | uint64(r.buf[r.pos])
		r.pos++
	}
	return v, nil
}

func (r *tlvReader) next() (tlvElement, error) {
	start := r.pos
	typ, err := r.readVarNumber()
	if err != nil {
		return tlvElement{}, err
	}
	length, err := r.readVarNumber()
	if err != nil {
		return tlvElement{}, err
	}
	if length > uint64(len(r.buf)-r.pos) {
		return tlvElement{}, fmt.Errorf("flic: truncated TLV value")
	}
	end := r.pos + int(length)
	elem := tlvElement{
		typ:   typ,
		value: r.buf[r.pos:end],
		raw:   r.buf[start:end],
	}
	r.pos = end
	return elem, nil
}
