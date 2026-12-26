package template

import (
	"reflect"
	"testing"

	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/search"
)

func mustOID(t *testing.T, dotted string) []byte {
	t.Helper()
	b, err := ber.EncodeOID(dotted)
	if err != nil {
		t.Fatalf("EncodeOID(%s): %v", dotted, err)
	}
	return b
}

func TestDecodeEnrollmentFlagsMapping(t *testing.T) {
	cases := []struct {
		value uint32
		want  []string
	}{
		{0, []string{}},
		{FlagIncludeSymmetricAlgorithms, []string{"INCLUDE_SYMMETRIC_ALGORITHMS"}},
		{FlagPendAllRequests, []string{"PEND_ALL_REQUESTS"}},
		{FlagAutoenrollment, []string{"AUTO_ENROLLMENT"}},
		{FlagAddTemplateName, []string{"ADD_TEMPLATE_NAME"}},
		{FlagBasicConstraintsEE, []string{"INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS"}},
		{0x21, []string{"INCLUDE_SYMMETRIC_ALGORITHMS", "AUTO_ENROLLMENT"}},
		{0x2221, []string{
			"INCLUDE_SYMMETRIC_ALGORITHMS",
			"AUTO_ENROLLMENT",
			"ADD_TEMPLATE_NAME",
			"ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL",
		}},
	}
	for _, c := range cases {
		got := DecodeEnrollmentFlags(c.value)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("DecodeEnrollmentFlags(0x%x) = %v, want %v", c.value, got, c.want)
		}
	}
}

func TestDecodeNameFlagsMapping(t *testing.T) {
	if got := DecodeNameFlags(NameFlagEnrolleeSuppliesSubject); !reflect.DeepEqual(got, []string{"ENROLLEE_SUPPLIES_SUBJECT"}) {
		t.Errorf("name flags = %v", got)
	}
	if got := DecodeNameFlags(NameFlagEnrolleeSuppliesSubjectAltName); !reflect.DeepEqual(got, []string{"ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME"}) {
		t.Errorf("name flags = %v", got)
	}
	if got := DecodeNameFlags(0); len(got) != 0 {
		t.Errorf("zero name flags = %v", got)
	}
}

func TestParseFlagStringFormats(t *testing.T) {
	cases := []struct {
		in      string
		want    uint32
		wantErr bool
	}{
		{"33", 0x21, false},
		{"0x21", 0x21, false},
		{"0X2221", 0x2221, false},
		{" 32 ", 0x20, false},
		{"-1", 0xFFFFFFFF, false},
		{"4294967295", 0xFFFFFFFF, false},
		{"", 0, true},
		{"zz", 0, true},
		{"9999999999999", 0, true},
	}
	for _, c := range cases {
		got, err := ParseFlagString(c.in)
		if (err != nil) != c.wantErr {
			t.Errorf("ParseFlagString(%q) error = %v, wantErr %v", c.in, err, c.wantErr)
			continue
		}
		if !c.wantErr && got != c.want {
			t.Errorf("ParseFlagString(%q) = 0x%x, want 0x%x", c.in, got, c.want)
		}
	}
}

func TestFlagBitsAscending(t *testing.T) {
	got := FlagBits(0x2221)
	want := []uint32{0x1, 0x20, 0x200, 0x2000}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FlagBits = %v, want %v", got, want)
	}
	if len(FlagBits(0)) != 0 {
		t.Errorf("zero has no bits")
	}
}

func TestEKUNameKnownAndUnknown(t *testing.T) {
	if got := EKUName(ClientAuthOID); got != "Client Authentication" {
		t.Errorf("client auth name = %q", got)
	}
	if got := EKUName("1.3.6.1.4.1.311.10.3.1"); got != "Microsoft Trust List Signing" {
		t.Errorf("trust list signing name = %q", got)
	}
	if got := EKUName("1.2.3.4.5.6"); got != "" {
		t.Errorf("unknown oid name = %q", got)
	}
	if got := EKUDisplay("1.2.3.4.5.6"); got != "1.2.3.4.5.6" {
		t.Errorf("unknown oid display = %q", got)
	}
}

func TestDecodeOIDValuesAcceptsDerAndStrings(t *testing.T) {
	got := DecodeOIDValues([][]byte{
		mustOID(t, "1.3.6.1.5.5.7.3.2"),
		[]byte("1.3.6.1.4.1.311.20.2.1"),
		{0xff, 0x00},
	})
	want := []string{"1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.20.2.1", "2.16176"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DecodeOIDValues = %v, want %v", got, want)
	}
	if len(DecodeOIDValues(nil)) != 0 {
		t.Errorf("nil values should decode to empty")
	}
}

func templateEntry(t *testing.T, enrollFlag string, nameFlag string, ekus [][]byte) search.Entry {
	t.Helper()
	return search.Entry{
		DN: "CN=ESC1Lab,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		Attrs: []search.Attr{
			{Name: "cn", Values: [][]byte{[]byte("ESC1Lab")}},
			{Name: "displayName", Values: [][]byte{[]byte("ESC1 Lab")}},
			{Name: "msPKI-Enrollment-Flag", Values: [][]byte{[]byte(enrollFlag)}},
			{Name: "msPKI-Certificate-Name-Flag", Values: [][]byte{[]byte(nameFlag)}},
			{Name: "msPKI-RA-Application-Policies", Values: [][]byte{[]byte("1.3.6.1.4.1.311.20.2.1")}},
			{Name: "pKIExtendedKeyUsage", Values: ekus},
		},
	}
}

func TestFromEntryDecodesFixture(t *testing.T) {
	tmpl, err := FromEntry(templateEntry(t, "32", "1", [][]byte{mustOID(t, ClientAuthOID)}))
	if err != nil {
		t.Fatalf("FromEntry: %v", err)
	}
	if tmpl.DN != "CN=ESC1Lab,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local" {
		t.Errorf("dn = %q", tmpl.DN)
	}
	if tmpl.CN != "ESC1Lab" || tmpl.DisplayName != "ESC1 Lab" {
		t.Errorf("names = %q %q", tmpl.CN, tmpl.DisplayName)
	}
	if tmpl.EnrollmentFlags != 0x20 || tmpl.NameFlags != 0x1 {
		t.Errorf("flags = 0x%x 0x%x", tmpl.EnrollmentFlags, tmpl.NameFlags)
	}
	if !reflect.DeepEqual(tmpl.RAPolicies, []string{"1.3.6.1.4.1.311.20.2.1"}) {
		t.Errorf("ra policies = %v", tmpl.RAPolicies)
	}
	if !reflect.DeepEqual(tmpl.EKUs, []string{ClientAuthOID}) {
		t.Errorf("ekus = %v", tmpl.EKUs)
	}
}

func TestFromEntryMissingFlagsDefaultZero(t *testing.T) {
	e := search.Entry{
		DN: "CN=Bare,CN=Certificate Templates,DC=corp,DC=local",
		Attrs: []search.Attr{
			{Name: "cn", Values: [][]byte{[]byte("Bare")}},
		},
	}
	tmpl, err := FromEntry(e)
	if err != nil {
		t.Fatalf("FromEntry: %v", err)
	}
	if tmpl.EnrollmentFlags != 0 || tmpl.NameFlags != 0 {
		t.Errorf("default flags = 0x%x 0x%x", tmpl.EnrollmentFlags, tmpl.NameFlags)
	}
	if tmpl.DisplayName != "" {
		t.Errorf("display name = %q", tmpl.DisplayName)
	}
}

func TestFromEntryRejectsGarbageFlagValue(t *testing.T) {
	e := search.Entry{
		DN: "CN=Bad,CN=Certificate Templates,DC=corp,DC=local",
		Attrs: []search.Attr{
			{Name: "msPKI-Enrollment-Flag", Values: [][]byte{[]byte("notanumber")}},
		},
	}
	if _, err := FromEntry(e); err == nil {
		t.Errorf("want error on garbage enrollment flag")
	}
}

func TestRiskyLogicCombinations(t *testing.T) {
	cases := []struct {
		name        string
		enrollFlag  uint32
		nameFlag    uint32
		ekus        []string
		wantRisky   bool
		wantReasons int
	}{
		{
			name:        "supplies subject plus no approval plus client auth",
			enrollFlag:  FlagAutoenrollment,
			nameFlag:    NameFlagEnrolleeSuppliesSubject,
			ekus:        []string{ClientAuthOID},
			wantRisky:   true,
			wantReasons: 3,
		},
		{
			name:        "manager approval mitigates",
			enrollFlag:  FlagAutoenrollment | FlagPendAllRequests,
			nameFlag:    NameFlagEnrolleeSuppliesSubject,
			ekus:        []string{ClientAuthOID},
			wantRisky:   false,
			wantReasons: 2,
		},
		{
			name:        "server auth only is not risky",
			enrollFlag:  FlagAutoenrollment,
			nameFlag:    NameFlagEnrolleeSuppliesSubject,
			ekus:        []string{ServerAuthOID},
			wantRisky:   false,
			wantReasons: 2,
		},
		{
			name:        "ad built subject is not risky",
			enrollFlag:  FlagAutoenrollment,
			nameFlag:    0,
			ekus:        []string{ClientAuthOID},
			wantRisky:   false,
			wantReasons: 2,
		},
		{
			name:        "smart card logon alone is not risky",
			enrollFlag:  0,
			nameFlag:    NameFlagEnrolleeSuppliesSubject,
			ekus:        []string{"1.3.6.1.4.1.311.20.2.2"},
			wantRisky:   false,
			wantReasons: 2,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tmpl := Template{
				DN:              "CN=Test,DC=corp,DC=local",
				CN:              "Test",
				EnrollmentFlags: c.enrollFlag,
				NameFlags:       c.nameFlag,
				EKUs:            c.ekus,
			}
			reasons := tmpl.RiskReasons()
			if len(reasons) != c.wantReasons {
				t.Fatalf("reasons = %v, want %d", reasons, c.wantReasons)
			}
			risky, got := tmpl.Risky()
			if risky != c.wantRisky {
				t.Fatalf("risky = %v, want %v", risky, c.wantRisky)
			}
			if c.wantRisky && len(got) != 3 {
				t.Fatalf("risky reasons = %v", got)
			}
			if !c.wantRisky && got != nil {
				t.Fatalf("non risky reasons = %v, want nil", got)
			}
		})
	}
}

func TestRiskyReasonsText(t *testing.T) {
	tmpl := Template{
		EnrollmentFlags: 0,
		NameFlags:       NameFlagEnrolleeSuppliesSubject,
		EKUs:            []string{ClientAuthOID},
	}
	want := []string{
		"enrollee supplies subject (msPKI-Certificate-Name-Flag ENROLLEE_SUPPLIES_SUBJECT 0x1)",
		"no manager approval required (msPKI-Enrollment-Flag PEND_ALL_REQUESTS 0x2 not set)",
		"client authentication EKU present (1.3.6.1.5.5.7.3.2)",
	}
	got := tmpl.RiskReasons()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reasons = %v, want %v", got, want)
	}
}

func TestRiskyTemplatesFilter(t *testing.T) {
	list := []Template{
		{CN: "Safe", EnrollmentFlags: FlagPendAllRequests, NameFlags: NameFlagEnrolleeSuppliesSubject, EKUs: []string{ClientAuthOID}},
		{CN: "Bad", NameFlags: NameFlagEnrolleeSuppliesSubject, EKUs: []string{ClientAuthOID}},
	}
	got := RiskyTemplates(list)
	if len(got) != 1 || got[0].CN != "Bad" {
		t.Errorf("RiskyTemplates = %+v", got)
	}
	if len(RiskyTemplates(nil)) != 0 {
		t.Errorf("nil list should return empty")
	}
}
