package ber

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestEncodeOIDClientAuthExactVector(t *testing.T) {
	got, err := EncodeOID("1.3.6.1.5.5.7.3.2")
	if err != nil {
		t.Fatalf("EncodeOID: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, "2b 06 01 05 05 07 03 02")) {
		t.Errorf("EncodeOID = %s, want 2b06010505070302", hex.EncodeToString(got))
	}
}

func TestEncodeOIDSecondArcAbove39(t *testing.T) {
	got, err := EncodeOID("2.999")
	if err != nil {
		t.Fatalf("EncodeOID: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, "88 37")) {
		t.Errorf("EncodeOID(2.999) = %s, want 8837", hex.EncodeToString(got))
	}
}

func TestDecodeOIDSplitsFirstArcs(t *testing.T) {
	got, err := DecodeOID(mustHex(t, "2b 06 01 05 05 07 03 02"))
	if err != nil {
		t.Fatalf("DecodeOID: %v", err)
	}
	if got != "1.3.6.1.5.5.7.3.2" {
		t.Errorf("DecodeOID = %q", got)
	}
	got, err = DecodeOID(mustHex(t, "88 37"))
	if err != nil {
		t.Fatalf("DecodeOID: %v", err)
	}
	if got != "2.999" {
		t.Errorf("DecodeOID = %q", got)
	}
}

func TestOIDRoundTripSample(t *testing.T) {
	samples := []string{
		"1.3.6.1.5.5.7.3.2",
		"1.3.6.1.4.1.311.10.3.1",
		"2.5.29.37.0",
		"1.3.6.1.5.2.3.4",
		"0.1.2",
	}
	for _, s := range samples {
		enc, err := EncodeOID(s)
		if err != nil {
			t.Fatalf("EncodeOID(%s): %v", s, err)
		}
		got, err := DecodeOID(enc)
		if err != nil {
			t.Fatalf("DecodeOID(%s): %v", s, err)
		}
		if got != s {
			t.Errorf("round trip %q became %q", s, got)
		}
	}
}

func TestOIDRejectsInvalidInput(t *testing.T) {
	if _, err := EncodeOID("1"); err == nil {
		t.Errorf("want error on single arc")
	}
	if _, err := EncodeOID("3.1.2"); err == nil {
		t.Errorf("want error on invalid first arc")
	}
	if _, err := EncodeOID("1.60.2"); err == nil {
		t.Errorf("want error on second arc above 39 under arc 1")
	}
	if _, err := EncodeOID("1.x.2"); err == nil {
		t.Errorf("want error on non numeric arc")
	}
	if _, err := DecodeOID(nil); err == nil {
		t.Errorf("want error on empty content")
	}
	if _, err := DecodeOID([]byte{0x80}); err == nil {
		t.Errorf("want error on truncated subidentifier")
	}
	got, err := DecodeOID([]byte{0x2b})
	if err != nil {
		t.Fatalf("DecodeOID single subidentifier: %v", err)
	}
	if got != "1.3" {
		t.Errorf("DecodeOID(2b) = %q, want 1.3", got)
	}
}
