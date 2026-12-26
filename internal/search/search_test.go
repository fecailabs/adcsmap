package search

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/message"
)

func sHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return b
}

func TestCASRequestExactVector(t *testing.T) {
	req := Request{
		Base:       "DC=corp,DC=local",
		Scope:      ScopeSub,
		Attr:       AttrObjectClass,
		Value:      ValueEnrollmentSvc,
		Attributes: []string{"cn", "dnsHostName"},
	}
	got, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := sHex(t, `
	04 10 44433d636f72702c44433d6c6f63616c
	0a 01 02
	0a 01 00
	02 01 00
	02 01 00
	01 01 00
	a3 23
	04 0b 6f626a656374436c617373
	04 14 704b49456e726f6c6c6d656e7453657276696365
	30 11
	04 02 636e
	04 0b 646e73486f73744e616d65
	`)
	if !bytes.Equal(got, want) {
		t.Errorf("cas request = %s", hex.EncodeToString(got))
	}
}

func TestTemplatesRequestExactVector(t *testing.T) {
	req := Request{
		Base:  "DC=corp,DC=local",
		Scope: ScopeSub,
		Attr:  AttrObjectClass,
		Value: ValueTemplate,
		Attributes: []string{
			"cn",
			"displayName",
			"msPKI-Enrollment-Flag",
			"msPKI-Certificate-Name-Flag",
			"msPKI-RA-Application-Policies",
			"pKIExtendedKeyUsage",
		},
	}
	got, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := sHex(t, `
	04 10 44433d636f72702c44433d6c6f63616c
	0a 01 02
	0a 01 00
	02 01 00
	02 01 00
	01 01 00
	a3 25
	04 0b 6f626a656374436c617373
	04 16 704b49436572746966696361746554656d706c617465
	30 79
	04 02 636e
	04 0b 646973706c61794e616d65
	04 15 6d73504b492d456e726f6c6c6d656e742d466c6167
	04 1b 6d73504b492d43657274696669636174652d4e616d652d466c6167
	04 1d 6d73504b492d52412d4170706c69636174696f6e2d506f6c6963696573
	04 13 704b49457874656e6465644b65795573616765
	`)
	if !bytes.Equal(got, want) {
		t.Errorf("templates request = %s", hex.EncodeToString(got))
	}
}

func TestTemplatesEnvelopeExactVector(t *testing.T) {
	req := Request{
		Base:  "DC=corp,DC=local",
		Scope: ScopeSub,
		Attr:  AttrObjectClass,
		Value: ValueTemplate,
		Attributes: []string{
			"cn",
			"displayName",
			"msPKI-Enrollment-Flag",
			"msPKI-Certificate-Name-Flag",
			"msPKI-RA-Application-Policies",
			"pKIExtendedKeyUsage",
		},
	}
	body, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := message.Encode(2, message.AppSearchRequest, body)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := sHex(t, `
	30 81 c9 02 01 02
	63 81 c3
	04 10 44433d636f72702c44433d6c6f63616c
	0a 01 02
	0a 01 00
	02 01 00
	02 01 00
	01 01 00
	a3 25
	04 0b 6f626a656374436c617373
	04 16 704b49436572746966696361746554656d706c617465
	30 79
	04 02 636e
	04 0b 646973706c61794e616d65
	04 15 6d73504b492d456e726f6c6c6d656e742d466c6167
	04 1b 6d73504b492d43657274696669636174652d4e616d652d466c6167
	04 1d 6d73504b492d52412d4170706c69636174696f6e2d506f6c6963696573
	04 13 704b49457874656e6465644b65795573616765
	`)
	if !bytes.Equal(got, want) {
		t.Errorf("templates envelope = %s", hex.EncodeToString(got))
	}
}

func TestParseEntryRawHexFixture(t *testing.T) {
	raw := sHex(t, `
	64 24
	04 15 434e3d782c44433d636f72702c44433d6c6f63616c
	30 0b
	30 09 04 02 636e 31 03 04 01 78
	`)
	entry, err := ParseEntry(raw)
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if entry.DN != "CN=x,DC=corp,DC=local" {
		t.Errorf("dn = %q", entry.DN)
	}
	if got := entry.First("CN"); got != "x" {
		t.Errorf("cn = %q", got)
	}
	if entry.First("sn") != "" {
		t.Errorf("missing attribute should be empty")
	}
}

func caFixtureEntry() Entry {
	return Entry{
		DN: "CN=CORP-CA,CN=Enrollment Services,DC=corp,DC=local",
		Attrs: []Attr{
			{Name: "cn", Values: [][]byte{[]byte("CORP-CA")}},
			{Name: "dnsHostName", Values: [][]byte{[]byte("ca.corp.local")}},
		},
	}
}

func clientAuthOIDBytes(t *testing.T) []byte {
	t.Helper()
	b, err := ber.EncodeOID("1.3.6.1.5.5.7.3.2")
	if err != nil {
		t.Fatalf("EncodeOID: %v", err)
	}
	return b
}

func templateFixtureEntry(t *testing.T) Entry {
	t.Helper()
	return Entry{
		DN: "CN=ESC1Lab,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		Attrs: []Attr{
			{Name: "cn", Values: [][]byte{[]byte("ESC1Lab")}},
			{Name: "displayName", Values: [][]byte{[]byte("ESC1 Lab")}},
			{Name: "msPKI-Enrollment-Flag", Values: [][]byte{[]byte("32")}},
			{Name: "msPKI-Certificate-Name-Flag", Values: [][]byte{[]byte("1")}},
			{Name: "msPKI-RA-Application-Policies", Values: [][]byte{[]byte("1.3.6.1.4.1.311.20.2.1")}},
			{Name: "pKIExtendedKeyUsage", Values: [][]byte{clientAuthOIDBytes(t)}},
		},
	}
}

func TestEncodeEntryParseEntryRoundTripCA(t *testing.T) {
	raw, err := EncodeEntry(caFixtureEntry())
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	got, err := ParseEntry(raw)
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if got.DN != "CN=CORP-CA,CN=Enrollment Services,DC=corp,DC=local" {
		t.Errorf("dn = %q", got.DN)
	}
	if got.First("cn") != "CORP-CA" || got.First("dnsHostName") != "ca.corp.local" {
		t.Errorf("attributes = %+v", got.Attrs)
	}
}

func TestEncodeEntryParseEntryRoundTripTemplate(t *testing.T) {
	want := templateFixtureEntry(t)
	raw, err := EncodeEntry(want)
	if err != nil {
		t.Fatalf("EncodeEntry: %v", err)
	}
	got, err := ParseEntry(raw)
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if got.First("msPKI-Enrollment-Flag") != "32" || got.First("msPKI-Certificate-Name-Flag") != "1" {
		t.Errorf("flag attributes = %+v", got.Attrs)
	}
	eku := got.Get("pKIExtendedKeyUsage")
	if len(eku) != 1 {
		t.Fatalf("eku values = %d", len(eku))
	}
	dotted, err := ber.DecodeOID(eku[0])
	if err != nil || dotted != "1.3.6.1.5.5.7.3.2" {
		t.Errorf("eku oid = %q %v", dotted, err)
	}
	if got.First("msPKI-RA-Application-Policies") != "1.3.6.1.4.1.311.20.2.1" {
		t.Errorf("ra policies = %+v", got.Get("msPKI-RA-Application-Policies"))
	}
}

func TestAttrTextFallsBackToHexForBinary(t *testing.T) {
	a := Attr{Name: "blob", Values: [][]byte{{0xff, 0x01}}}
	if got := a.Text()[0]; got != "0xff01" {
		t.Errorf("binary text = %q", got)
	}
}

func TestEqualFoldMatchesCaseInsensitive(t *testing.T) {
	e := Entry{DN: "x", Attrs: []Attr{{Name: "cn", Values: [][]byte{[]byte("v")}}}}
	if e.First("CN") != "v" || e.First("cN") != "v" {
		t.Errorf("case insensitive lookup failed")
	}
	if len(e.Get("dn")) != 0 {
		t.Errorf("dn is not an attribute")
	}
}

func TestDoneAndEncodeDone(t *testing.T) {
	res := message.Result{Code: 0}
	raw, err := EncodeDone(res)
	if err != nil {
		t.Fatalf("EncodeDone: %v", err)
	}
	if !bytes.Equal(raw, sHex(t, "0a 01 00 04 00 04 00")) {
		t.Errorf("done content = %s", hex.EncodeToString(raw))
	}
	got, err := Done(sHex(t, "0a 01 00 04 00 04 00"))
	if err != nil {
		t.Fatalf("Done: %v", err)
	}
	if got.Code != 0 {
		t.Errorf("done code = %d", got.Code)
	}
}

func TestParseEntryRejectsMalformed(t *testing.T) {
	if _, err := ParseEntry(sHex(t, "04 00")); err == nil {
		t.Errorf("want error on primitive entry")
	}
	if _, err := ParseEntry(sHex(t, "30 04 04 00 04 00")); err == nil {
		t.Errorf("want error on wrong field count")
	}
}
