package ber

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return b
}

func TestEncodeIntegerExactVectors(t *testing.T) {
	cases := []struct {
		value int64
		want  string
	}{
		{0, "020100"},
		{3, "020103"},
		{127, "02017f"},
		{128, "02020080"},
		{256, "02020100"},
		{-1, "0201ff"},
		{-128, "020180"},
		{-129, "0202ff7f"},
		{2147483647, "02047fffffff"},
		{-2147483648, "020480000000"},
	}
	for _, c := range cases {
		got, err := Integer(c.value)
		if err != nil {
			t.Fatalf("Integer(%d): %v", c.value, err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Errorf("Integer(%d) = %s, want %s", c.value, hex.EncodeToString(got), c.want)
		}
	}
}

func TestEnumeratedMatchesIntegerEncoding(t *testing.T) {
	got, err := Enumerated(2)
	if err != nil {
		t.Fatalf("Enumerated: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, "0a0102")) {
		t.Errorf("Enumerated(2) = %s, want 0a0102", hex.EncodeToString(got))
	}
}

func TestOctetStringLongFormLength(t *testing.T) {
	got, err := OctetString(strings.Repeat("a", 200))
	if err != nil {
		t.Fatalf("OctetString: %v", err)
	}
	if !bytes.HasPrefix(got, mustHex(t, "04 81 c8")) {
		t.Errorf("long form prefix = %s, want 0481c8", hex.EncodeToString(got[:3]))
	}
	decoded, err := Decode(got)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if string(decoded.Content) != strings.Repeat("a", 200) {
		t.Errorf("round trip mismatch")
	}
}

func TestBooleanAndNullExactBytes(t *testing.T) {
	tv, err := Boolean(true)
	if err != nil {
		t.Fatalf("Boolean: %v", err)
	}
	fv, err := Boolean(false)
	if err != nil {
		t.Fatalf("Boolean: %v", err)
	}
	if !bytes.Equal(tv, mustHex(t, "0101ff")) || !bytes.Equal(fv, mustHex(t, "010100")) {
		t.Errorf("boolean bytes mismatch: %x %x", tv, fv)
	}
	if !bytes.Equal(Null(), mustHex(t, "0500")) {
		t.Errorf("null bytes mismatch: %x", Null())
	}
}

func TestSequenceExactVector(t *testing.T) {
	one, _ := Integer(2)
	str, _ := OctetString("a")
	got, err := Sequence(one, str)
	if err != nil {
		t.Fatalf("Sequence: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, "30 06 02 01 02 04 01 61")) {
		t.Errorf("Sequence = %s, want 3006020102040161", hex.EncodeToString(got))
	}
}

func TestApplicationAndContextTags(t *testing.T) {
	got, err := ApplicationConstructed(3, mustHex(t, "0400"))
	if err != nil {
		t.Fatalf("ApplicationConstructed: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, "63 02 04 00")) {
		t.Errorf("application tag bytes = %s", hex.EncodeToString(got))
	}
	cs, err := ContextString(0, "")
	if err != nil {
		t.Fatalf("ContextString: %v", err)
	}
	if !bytes.Equal(cs, mustHex(t, "8000")) {
		t.Errorf("context string bytes = %s", hex.EncodeToString(cs))
	}
	present, err := ContextString(7, "objectClass")
	if err != nil {
		t.Fatalf("ContextString: %v", err)
	}
	if !bytes.Equal(present, mustHex(t, "87 0b 6f626a656374436c617373")) {
		t.Errorf("present filter bytes = %s", hex.EncodeToString(present))
	}
}

func TestDecodeRejectsTruncatedAndIndefinite(t *testing.T) {
	if _, err := Decode(mustHex(t, "30")); err == nil {
		t.Errorf("want error on short input")
	}
	if _, err := Decode(mustHex(t, "30 05 02 01 02")); err == nil {
		t.Errorf("want error on truncated content")
	}
	if _, err := Decode(mustHex(t, "30 80 02 01 02")); err == nil {
		t.Errorf("want error on indefinite length")
	}
	if _, err := Decode(mustHex(t, "1f 81 01 00")); err == nil {
		t.Errorf("want error on high tag number")
	}
}

func TestDecodeParsesTLVFields(t *testing.T) {
	got, err := Decode(mustHex(t, "61 1a 0a 01 31 04 00 04 13 496e76616c69642063726564656e7469616c73"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got.Class != ClassApplication || !got.Constructed || got.Tag != 1 {
		t.Errorf("TLV fields wrong: %+v", got)
	}
	if len(got.Content) != 26 {
		t.Errorf("content length = %d, want 26", len(got.Content))
	}
	if !bytes.Equal(got.Bytes, mustHex(t, "61 1a 0a 01 31 04 00 04 13 496e76616c69642063726564656e7469616c73")) {
		t.Errorf("Bytes not preserved")
	}
}

func TestChildrenParsesAllSiblings(t *testing.T) {
	root, err := Decode(mustHex(t, "30 08 02 01 01 60 03 02 01 03"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	kids, err := Children(root)
	if err != nil {
		t.Fatalf("Children: %v", err)
	}
	if len(kids) != 2 {
		t.Fatalf("got %d children, want 2", len(kids))
	}
	if id, err := kids[0].Int(); err != nil || id != 1 {
		t.Errorf("message id child = %d %v", id, err)
	}
	if kids[1].Tag != 0 || kids[1].Class != ClassApplication {
		t.Errorf("protocol op child wrong: %+v", kids[1])
	}
}

func TestIntDecodesTwosComplement(t *testing.T) {
	negTLV := TLV{Content: mustHex(t, "ff")}
	neg, err := negTLV.Int()
	if err != nil || neg != -1 {
		t.Errorf("Int(ff) = %d %v", neg, err)
	}
	posTLV := TLV{Content: mustHex(t, "00 80")}
	pos, err := posTLV.Int()
	if err != nil || pos != 128 {
		t.Errorf("Int(0080) = %d %v", pos, err)
	}
	emptyTLV := TLV{Content: nil}
	if _, err := emptyTLV.Int(); err == nil {
		t.Errorf("want error on empty integer content")
	}
}

func TestStringRejectsConstructedAndBinary(t *testing.T) {
	root, _ := Decode(mustHex(t, "30 00"))
	if _, err := root.String(); err == nil {
		t.Errorf("want error on constructed string")
	}
	badTLV := TLV{Content: []byte{0xff, 0xfe}}
	if _, err := badTLV.String(); err == nil {
		t.Errorf("want error on invalid UTF-8")
	}
	goodTLV := TLV{Content: []byte("CN=x")}
	if s, err := goodTLV.String(); err != nil || s != "CN=x" {
		t.Errorf("String = %q %v", s, err)
	}
}
