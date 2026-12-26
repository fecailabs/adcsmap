package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fecailabs/adcsmap/internal/search"
	"github.com/fecailabs/adcsmap/internal/template"
)

func testOptions(buf *bytes.Buffer) Options {
	return Options{Out: buf, Errs: buf, Color: false}
}

func TestBannerRespectsQuietAndJSON(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	if err := Banner(o); err != nil {
		t.Fatalf("Banner: %v", err)
	}
	if !strings.Contains(buf.String(), "adcsmap 0.1.0") {
		t.Errorf("plain output should contain banner header")
	}
	buf.Reset()
	o.Quiet = true
	if err := Banner(o); err != nil {
		t.Fatalf("Banner: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("quiet banner wrote %d bytes", buf.Len())
	}
	buf.Reset()
	o.Quiet = false
	o.JSON = true
	if err := Banner(o); err != nil {
		t.Fatalf("Banner: %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("json banner wrote %d bytes", buf.Len())
	}
}

func TestInfoGoesToErrorsAndHonoursQuiet(t *testing.T) {
	var out, errs bytes.Buffer
	o := Options{Out: &out, Errs: &errs}
	Info(o, "saved %d rows", 3)
	if errs.String() != "saved 3 rows\n" || out.Len() != 0 {
		t.Errorf("info = %q %q", errs.String(), out.String())
	}
	o.Quiet = true
	errs.Reset()
	Info(o, "hidden")
	if errs.Len() != 0 {
		t.Errorf("quiet info wrote bytes")
	}
}

func TestCAsTextTableAlignment(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	list := []search.CA{
		{Name: "CORP-CA", Host: "ca.corp.local", DN: "CN=CORP-CA,CN=Enrollment Services,DC=corp,DC=local"},
		{Name: "LAB", Host: "lab.local", DN: "CN=LAB,CN=Enrollment Services,DC=lab,DC=local"},
	}
	if err := CAs(o, list); err != nil {
		t.Fatalf("CAs: %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(lines))
	}
	if !strings.HasPrefix(lines[0], "CA Name") || !strings.Contains(lines[0], "Distinguished Name") {
		t.Errorf("header line = %q", lines[0])
	}
	if !strings.Contains(lines[1], "ca.corp.local") || !strings.Contains(lines[1], "CN=CORP-CA") {
		t.Errorf("row line = %q", lines[1])
	}
}

func TestCAsJSONShape(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	o.JSON = true
	list := []search.CA{{Name: "CORP-CA", Host: "ca.corp.local", DN: "CN=CORP-CA"}}
	if err := CAs(o, list); err != nil {
		t.Fatalf("CAs: %v", err)
	}
	want := `[
  {
    "name": "CORP-CA",
    "dns_hostname": "ca.corp.local",
    "dn": "CN=CORP-CA"
  }
]`
	if buf.String() != want+"\n" {
		t.Errorf("json = %q", buf.String())
	}
}

func TestTemplatesTextBlock(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	list := []template.Template{{
		DN:              "CN=User,CN=Certificate Templates,DC=corp,DC=local",
		CN:              "User",
		DisplayName:     "User",
		EnrollmentFlags: 0x21,
		NameFlags:       0,
		EKUs:            []string{template.ClientAuthOID},
	}}
	if err := Templates(o, list); err != nil {
		t.Fatalf("Templates: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "CN: User\n") {
		t.Errorf("missing cn line: %q", out)
	}
	if !strings.Contains(out, "  Enrollment Flags:          0x21 INCLUDE_SYMMETRIC_ALGORITHMS, AUTO_ENROLLMENT") {
		t.Errorf("missing enrollment flags line: %q", out)
	}
	if !strings.Contains(out, "  Extended Key Usages:       Client Authentication") {
		t.Errorf("missing eku line: %q", out)
	}
	if !strings.Contains(out, "  RA Application Policies:   (none)") {
		t.Errorf("missing ra line: %q", out)
	}
}

func TestTemplatesJSONShape(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	o.JSON = true
	list := []template.Template{{
		DN:              "CN=ESC1Lab",
		CN:              "ESC1Lab",
		DisplayName:     "ESC1 Lab",
		EnrollmentFlags: 0x20,
		NameFlags:       0x1,
		RAPolicies:      []string{"1.3.6.1.4.1.311.20.2.1"},
		EKUs:            []string{template.ClientAuthOID},
	}}
	if err := Templates(o, list); err != nil {
		t.Fatalf("Templates: %v", err)
	}
	want := `[
  {
    "dn": "CN=ESC1Lab",
    "cn": "ESC1Lab",
    "display_name": "ESC1 Lab",
    "enrollment_flags": "0x20",
    "enrollment_flag_names": [
      "AUTO_ENROLLMENT"
    ],
    "name_flags": "0x1",
    "name_flag_names": [
      "ENROLLEE_SUPPLIES_SUBJECT"
    ],
    "ra_application_policies": [
      {
        "oid": "1.3.6.1.4.1.311.20.2.1",
        "name": "Certificate Request Agent"
      }
    ],
    "extended_key_usages": [
      {
        "oid": "1.3.6.1.5.5.7.3.2",
        "name": "Client Authentication"
      }
    ],
    "risky": true
  }
]`
	if buf.String() != want+"\n" {
		t.Errorf("json = %q", buf.String())
	}
}

func TestRiskyTextWithReasons(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	list := []template.Template{{
		CN:        "ESC1Lab",
		NameFlags: template.NameFlagEnrolleeSuppliesSubject,
		EKUs:      []string{template.ClientAuthOID},
	}}
	if err := Risky(o, list); err != nil {
		t.Fatalf("Risky: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "1 risky certificate template found") {
		t.Errorf("missing summary: %q", out)
	}
	if !strings.Contains(out, "RISKY: ESC1Lab ()") {
		t.Errorf("missing risky line: %q", out)
	}
	if !strings.Contains(out, "  - enrollee supplies subject (msPKI-Certificate-Name-Flag ENROLLEE_SUPPLIES_SUBJECT 0x1)") {
		t.Errorf("missing reason: %q", out)
	}
}

func TestRiskyTextEmptyList(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	if err := Risky(o, nil); err != nil {
		t.Fatalf("Risky: %v", err)
	}
	if buf.String() != "no risky certificate templates found\n" {
		t.Errorf("empty risky output = %q", buf.String())
	}
}

func TestRiskyJSONWithReasons(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	o.JSON = true
	list := []template.Template{{
		DN:          "CN=ESC1Lab",
		CN:          "ESC1Lab",
		DisplayName: "ESC1 Lab",
		NameFlags:   template.NameFlagEnrolleeSuppliesSubject,
		EKUs:        []string{template.ClientAuthOID},
	}}
	if err := Risky(o, list); err != nil {
		t.Fatalf("Risky: %v", err)
	}
	want := `[
  {
    "dn": "CN=ESC1Lab",
    "cn": "ESC1Lab",
    "display_name": "ESC1 Lab",
    "reasons": [
      "enrollee supplies subject (msPKI-Certificate-Name-Flag ENROLLEE_SUPPLIES_SUBJECT 0x1)",
      "no manager approval required (msPKI-Enrollment-Flag PEND_ALL_REQUESTS 0x2 not set)",
      "client authentication EKU present (1.3.6.1.5.5.7.3.2)"
    ]
  }
]`
	if buf.String() != want+"\n" {
		t.Errorf("json = %q", buf.String())
	}
}

func TestDecodeTextSections(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	res := DecodeResult{
		Flags:         0x2221,
		HaveFlags:     true,
		NameFlags:     0x1,
		HaveNameFlags: true,
		EKUs: []EKU{
			{OID: template.ClientAuthOID, Name: "Client Authentication"},
			{OID: "1.2.3.4.5", Name: ""},
		},
	}
	if err := Decode(o, res); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Enrollment Flags 0x2221:") {
		t.Errorf("missing flags header: %q", out)
	}
	if !strings.Contains(out, "  - 0x00000001 INCLUDE_SYMMETRIC_ALGORITHMS") {
		t.Errorf("missing bit line: %q", out)
	}
	if !strings.Contains(out, "  - 0x00002000 ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL") {
		t.Errorf("missing high bit line: %q", out)
	}
	if !strings.Contains(out, "Name Flags 0x1:") || !strings.Contains(out, "  - 0x00000001 ENROLLEE_SUPPLIES_SUBJECT") {
		t.Errorf("missing name flags section: %q", out)
	}
	if !strings.Contains(out, "  - 1.2.3.4.5 ") {
		t.Errorf("unknown eku should render raw: %q", out)
	}
}

func TestDecodeJSONOmitemptySections(t *testing.T) {
	var buf bytes.Buffer
	o := testOptions(&buf)
	o.JSON = true
	res := DecodeResult{Flags: 0x2, HaveFlags: true}
	if err := Decode(o, res); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := `{
  "enrollment_flags": "0x2",
  "enrollment_flag_names": [
    "PEND_ALL_REQUESTS"
  ]
}`
	if buf.String() != want+"\n" {
		t.Errorf("json = %q", buf.String())
	}
}
