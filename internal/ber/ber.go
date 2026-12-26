package ber

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	ClassUniversal   byte = 0x00
	ClassApplication byte = 0x40
	ClassContext     byte = 0x80
	ClassPrivate     byte = 0xC0
)

const (
	TagBoolean     byte = 1
	TagInteger     byte = 2
	TagOctetString byte = 4
	TagNull        byte = 5
	TagEnumerated  byte = 10
	TagSequence    byte = 16
	TagSet         byte = 17
)

var ErrTruncated = errors.New("ber: truncated element")

var ErrHighTag = errors.New("ber: high tag numbers are not supported")

var ErrIndefinite = errors.New("ber: indefinite lengths are not supported")

var ErrTooLarge = errors.New("ber: encoded element is too large")

const MaxLongFormBytes = 4

type TLV struct {
	Class       byte
	Constructed bool
	Tag         byte
	Content     []byte
	Bytes       []byte
}

func EncodeLength(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("ber: negative length %d", length)
	}
	if length < 0x80 {
		return []byte{byte(length)}, nil
	}
	var raw []byte
	for n := length; n > 0; n >>= 8 {
		raw = append([]byte{byte(n)}, raw...)
	}
	if len(raw) > MaxLongFormBytes {
		return nil, fmt.Errorf("%w: length %d exceeds %d long form bytes", ErrTooLarge, length, MaxLongFormBytes)
	}
	out := make([]byte, 0, len(raw)+1)
	out = append(out, byte(0x80|len(raw)))
	out = append(out, raw...)
	return out, nil
}

func header(class byte, constructed bool, tag byte, contentLen int) ([]byte, error) {
	if tag > 30 {
		return nil, ErrHighTag
	}
	l, err := EncodeLength(contentLen)
	if err != nil {
		return nil, err
	}
	ident := class | tag
	if constructed {
		ident |= 0x20
	}
	out := make([]byte, 0, 1+len(l)+contentLen)
	out = append(out, ident)
	out = append(out, l...)
	return out, nil
}

func wrap(class byte, constructed bool, tag byte, parts ...[]byte) ([]byte, error) {
	contentLen := 0
	for _, p := range parts {
		contentLen += len(p)
	}
	h, err := header(class, constructed, tag, contentLen)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(h)+contentLen)
	out = append(out, h...)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out, nil
}

func Sequence(parts ...[]byte) ([]byte, error) {
	return wrap(ClassUniversal, true, TagSequence, parts...)
}

func Set(parts ...[]byte) ([]byte, error) {
	return wrap(ClassUniversal, true, TagSet, parts...)
}

func ApplicationConstructed(tag byte, parts ...[]byte) ([]byte, error) {
	return wrap(ClassApplication, true, tag, parts...)
}

func ContextConstructed(tag byte, parts ...[]byte) ([]byte, error) {
	return wrap(ClassContext, true, tag, parts...)
}

func ContextString(tag byte, value string) ([]byte, error) {
	return wrap(ClassContext, false, tag, []byte(value))
}

func OctetString(value string) ([]byte, error) {
	return wrap(ClassUniversal, false, TagOctetString, []byte(value))
}

func Raw(value []byte) ([]byte, error) {
	return wrap(ClassUniversal, false, TagOctetString, value)
}

func Boolean(value bool) ([]byte, error) {
	b := byte(0)
	if value {
		b = 0xFF
	}
	return wrap(ClassUniversal, false, TagBoolean, []byte{b})
}

func integerBytes(v int64) []byte {
	var out []byte
	for {
		out = append([]byte{byte(v)}, out...)
		v >>= 8
		if (v == 0 && out[0]&0x80 == 0) || (v == -1 && out[0]&0x80 != 0) {
			break
		}
	}
	return out
}

func Integer(v int64) ([]byte, error) {
	return wrap(ClassUniversal, false, TagInteger, integerBytes(v))
}

func Enumerated(v int64) ([]byte, error) {
	return wrap(ClassUniversal, false, TagEnumerated, integerBytes(v))
}

func Null() []byte {
	return []byte{0x05, 0x00}
}

func Decode(data []byte) (TLV, error) {
	if len(data) < 2 {
		return TLV{}, ErrTruncated
	}
	ident := data[0]
	t := TLV{Class: ident & 0xC0, Constructed: ident&0x20 != 0, Tag: ident & 0x1F}
	if t.Tag == 0x1F {
		return TLV{}, ErrHighTag
	}
	headerLen := 2
	contentLen := int(data[1])
	if contentLen >= 0x80 {
		n := contentLen & 0x7F
		if n == 0 {
			return TLV{}, ErrIndefinite
		}
		if n > MaxLongFormBytes || len(data) < 2+n {
			return TLV{}, ErrTruncated
		}
		contentLen = 0
		for _, b := range data[2 : 2+n] {
			contentLen = contentLen<<8 | int(b)
		}
		headerLen = 2 + n
	}
	if contentLen < 0 || len(data) < headerLen+contentLen {
		return TLV{}, ErrTruncated
	}
	t.Content = data[headerLen : headerLen+contentLen]
	t.Bytes = data[:headerLen+contentLen]
	return t, nil
}

func Children(t TLV) ([]TLV, error) {
	if !t.Constructed {
		return nil, fmt.Errorf("ber: element with tag %d is not constructed", t.Tag)
	}
	var out []TLV
	rest := t.Content
	for len(rest) > 0 {
		c, err := Decode(rest)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		rest = rest[len(c.Bytes):]
	}
	return out, nil
}

func (t TLV) String() (string, error) {
	if t.Constructed {
		return "", fmt.Errorf("ber: constructed element with tag %d is not a string", t.Tag)
	}
	if !utf8.Valid(t.Content) {
		return "", fmt.Errorf("ber: element with tag %d is not valid UTF-8", t.Tag)
	}
	return string(t.Content), nil
}

func (t TLV) Int() (int64, error) {
	if t.Constructed {
		return 0, fmt.Errorf("ber: constructed element with tag %d is not an integer", t.Tag)
	}
	if len(t.Content) == 0 || len(t.Content) > 8 {
		return 0, fmt.Errorf("ber: integer content has invalid length %d", len(t.Content))
	}
	var v int64
	if t.Content[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range t.Content {
		v = v<<8 | int64(b)
	}
	return v, nil
}
