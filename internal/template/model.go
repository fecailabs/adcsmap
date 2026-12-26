package template

import (
	"fmt"

	"github.com/fecailabs/adcsmap/internal/search"
)

const (
	AttrEnrollmentFlag = "msPKI-Enrollment-Flag"
	AttrNameFlag       = "msPKI-Certificate-Name-Flag"
	AttrRAPolicies     = "msPKI-RA-Application-Policies"
	AttrExtendedEKU    = "pKIExtendedKeyUsage"
)

type Template struct {
	DN              string
	CN              string
	DisplayName     string
	EnrollmentFlags uint32
	NameFlags       uint32
	RAPolicies      []string
	EKUs            []string
}

func FromEntry(e search.Entry) (Template, error) {
	t := Template{
		DN:          e.DN,
		CN:          e.First("cn"),
		DisplayName: e.First("displayName"),
	}
	var err error
	if t.EnrollmentFlags, err = parseFlagAttr(e, AttrEnrollmentFlag); err != nil {
		return Template{}, err
	}
	if t.NameFlags, err = parseFlagAttr(e, AttrNameFlag); err != nil {
		return Template{}, err
	}
	t.RAPolicies = DecodeOIDValues(e.Get(AttrRAPolicies))
	t.EKUs = DecodeOIDValues(e.Get(AttrExtendedEKU))
	return t, nil
}

func parseFlagAttr(e search.Entry, name string) (uint32, error) {
	values := e.GetText(name)
	if len(values) == 0 {
		return 0, nil
	}
	v, err := ParseFlagString(values[0])
	if err != nil {
		return 0, fmt.Errorf("template %s: attribute %s: %w", e.DN, name, err)
	}
	return v, nil
}

func (t Template) SuppliesSubject() bool {
	return t.NameFlags&NameFlagEnrolleeSuppliesSubject != 0
}

func (t Template) ManagerApprovalRequired() bool {
	return t.EnrollmentFlags&FlagPendAllRequests != 0
}

func (t Template) HasClientAuth() bool {
	for _, oid := range t.EKUs {
		if oid == ClientAuthOID {
			return true
		}
	}
	return false
}

const (
	reasonSuppliesSubject = "enrollee supplies subject (msPKI-Certificate-Name-Flag ENROLLEE_SUPPLIES_SUBJECT 0x1)"
	reasonNoApproval      = "no manager approval required (msPKI-Enrollment-Flag PEND_ALL_REQUESTS 0x2 not set)"
	reasonClientAuth      = "client authentication EKU present (" + ClientAuthOID + ")"
)

func (t Template) RiskReasons() []string {
	var out []string
	if t.SuppliesSubject() {
		out = append(out, reasonSuppliesSubject)
	}
	if !t.ManagerApprovalRequired() {
		out = append(out, reasonNoApproval)
	}
	if t.HasClientAuth() {
		out = append(out, reasonClientAuth)
	}
	return out
}

func (t Template) Risky() (bool, []string) {
	reasons := t.RiskReasons()
	if len(reasons) == 3 {
		return true, reasons
	}
	return false, nil
}

func (t Template) EnrollmentFlagNames() []string {
	return DecodeEnrollmentFlags(t.EnrollmentFlags)
}

func (t Template) NameFlagNames() []string {
	return DecodeNameFlags(t.NameFlags)
}

func (t Template) RiskyDisplay() bool {
	risky, _ := t.Risky()
	return risky
}

func RiskyTemplates(list []Template) []Template {
	out := make([]Template, 0, len(list))
	for _, t := range list {
		if risky, _ := t.Risky(); risky {
			out = append(out, t)
		}
	}
	return out
}
