package template

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	FlagIncludeSymmetricAlgorithms uint32 = 0x00000001
	FlagPendAllRequests            uint32 = 0x00000002
	FlagPublishToKRAContainer      uint32 = 0x00000004
	FlagPublishToDS                uint32 = 0x00000008
	FlagAutoenrollmentCheckUserDS  uint32 = 0x00000010
	FlagAutoenrollment             uint32 = 0x00000020
	FlagPreviousApprovalReenroll   uint32 = 0x00000040
	FlagDomainAuthNotRequired      uint32 = 0x00000080
	FlagUserInteractionRequired    uint32 = 0x00000100
	FlagAddTemplateName            uint32 = 0x00000200
	FlagRemoveInvalidCerts         uint32 = 0x00000400
	FlagAllowEnrollOnBehalfOf      uint32 = 0x00000800
	FlagAddOCSPNoCheck             uint32 = 0x00001000
	FlagEnableKeyReuse             uint32 = 0x00002000
	FlagNoRevocationInfo           uint32 = 0x00004000
	FlagBasicConstraintsEE         uint32 = 0x00008000
	FlagKeyBasedRenewalReenroll    uint32 = 0x00010000
	FlagIssuancePoliciesFromReq    uint32 = 0x00020000
	FlagSkipAutoRenewal            uint32 = 0x00040000
	FlagNoSecurityExtension        uint32 = 0x00080000
)

const (
	NameFlagEnrolleeSuppliesSubject        uint32 = 0x00000001
	NameFlagOldCertSuppliesSubject         uint32 = 0x00000008
	NameFlagEnrolleeSuppliesSubjectAltName uint32 = 0x00010000
	NameFlagSubjectAltRequireDomainDNS     uint32 = 0x00400000
	NameFlagSubjectAltRequireSPN           uint32 = 0x00800000
	NameFlagSubjectAltRequireDirectoryGUID uint32 = 0x01000000
	NameFlagSubjectAltRequireUPN           uint32 = 0x02000000
	NameFlagSubjectAltRequireEmail         uint32 = 0x04000000
	NameFlagSubjectAltRequireDNS           uint32 = 0x08000000
	NameFlagSubjectRequireDNSAsCN          uint32 = 0x10000000
	NameFlagSubjectRequireEmail            uint32 = 0x20000000
	NameFlagSubjectRequireCommonName       uint32 = 0x40000000
	NameFlagSubjectRequireDirectoryPath    uint32 = 0x80000000
)

type flagDef struct {
	Bit  uint32
	Name string
}

var enrollmentFlagDefs = []flagDef{
	{FlagIncludeSymmetricAlgorithms, "INCLUDE_SYMMETRIC_ALGORITHMS"},
	{FlagPendAllRequests, "PEND_ALL_REQUESTS"},
	{FlagPublishToKRAContainer, "PUBLISH_TO_KRA_CONTAINER"},
	{FlagPublishToDS, "PUBLISH_TO_DS"},
	{FlagAutoenrollmentCheckUserDS, "AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE"},
	{FlagAutoenrollment, "AUTO_ENROLLMENT"},
	{FlagPreviousApprovalReenroll, "PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT"},
	{FlagDomainAuthNotRequired, "DOMAIN_AUTHENTICATION_NOT_REQUIRED"},
	{FlagUserInteractionRequired, "USER_INTERACTION_REQUIRED"},
	{FlagAddTemplateName, "ADD_TEMPLATE_NAME"},
	{FlagRemoveInvalidCerts, "REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE"},
	{FlagAllowEnrollOnBehalfOf, "ALLOW_ENROLL_ON_BEHALF_OF"},
	{FlagAddOCSPNoCheck, "ADD_OCSP_NOCHECK"},
	{FlagEnableKeyReuse, "ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL"},
	{FlagNoRevocationInfo, "NOREVOCATIONINFOINISSUEDCERTS"},
	{FlagBasicConstraintsEE, "INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS"},
	{FlagKeyBasedRenewalReenroll, "ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT"},
	{FlagIssuancePoliciesFromReq, "ISSUANCE_POLICIES_FROM_REQUEST"},
	{FlagSkipAutoRenewal, "SKIP_AUTO_RENEWAL"},
	{FlagNoSecurityExtension, "NO_SECURITY_EXTENSION"},
}

var nameFlagDefs = []flagDef{
	{NameFlagEnrolleeSuppliesSubject, "ENROLLEE_SUPPLIES_SUBJECT"},
	{NameFlagOldCertSuppliesSubject, "OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME"},
	{NameFlagEnrolleeSuppliesSubjectAltName, "ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME"},
	{NameFlagSubjectAltRequireDomainDNS, "SUBJECT_ALT_REQUIRE_DOMAIN_DNS"},
	{NameFlagSubjectAltRequireSPN, "SUBJECT_ALT_REQUIRE_SPN"},
	{NameFlagSubjectAltRequireDirectoryGUID, "SUBJECT_ALT_REQUIRE_DIRECTORY_GUID"},
	{NameFlagSubjectAltRequireUPN, "SUBJECT_ALT_REQUIRE_UPN"},
	{NameFlagSubjectAltRequireEmail, "SUBJECT_ALT_REQUIRE_EMAIL"},
	{NameFlagSubjectAltRequireDNS, "SUBJECT_ALT_REQUIRE_DNS"},
	{NameFlagSubjectRequireDNSAsCN, "SUBJECT_REQUIRE_DNS_AS_CN"},
	{NameFlagSubjectRequireEmail, "SUBJECT_REQUIRE_EMAIL"},
	{NameFlagSubjectRequireCommonName, "SUBJECT_REQUIRE_COMMON_NAME"},
	{NameFlagSubjectRequireDirectoryPath, "SUBJECT_REQUIRE_DIRECTORY_PATH"},
}

func decodeFlagList(defs []flagDef, v uint32) []string {
	out := make([]string, 0, len(defs))
	for _, d := range defs {
		if v&d.Bit != 0 {
			out = append(out, d.Name)
		}
	}
	return out
}

func DecodeEnrollmentFlags(v uint32) []string {
	return decodeFlagList(enrollmentFlagDefs, v)
}

func DecodeNameFlags(v uint32) []string {
	return decodeFlagList(nameFlagDefs, v)
}

func FlagBits(v uint32) []uint32 {
	out := make([]uint32, 0, 8)
	for bit := 0; bit < 32; bit++ {
		if v&(1<<uint(bit)) != 0 {
			out = append(out, uint32(1)<<uint(bit))
		}
	}
	return out
}

func enrollmentFlagName(bit uint32) string {
	for _, d := range enrollmentFlagDefs {
		if d.Bit == bit {
			return d.Name
		}
	}
	return fmt.Sprintf("BIT_0x%08x", bit)
}

func nameFlagName(bit uint32) string {
	for _, d := range nameFlagDefs {
		if d.Bit == bit {
			return d.Name
		}
	}
	return fmt.Sprintf("BIT_0x%08x", bit)
}

func FormatFlags(v uint32) string {
	return fmt.Sprintf("0x%x", v)
}

func ParseFlagString(s string) (uint32, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("empty flag value")
	}
	if strings.HasPrefix(trimmed, "-") {
		v, err := strconv.ParseInt(trimmed, 0, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid flag value %q", s)
		}
		return uint32(v), nil
	}
	v, err := strconv.ParseUint(trimmed, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid flag value %q", s)
	}
	return uint32(v), nil
}
