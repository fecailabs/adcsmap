# adcsmap

Active Directory Certificate Services enumerator decoding risky certificate templates for authorised PKI security assessments (Go).

adcsmap speaks LDAPv3 over TCP with a self-contained BER codec (no third-party dependencies), enumerates certificate authorities and certificate templates from an Active Directory forest, decodes template flag attributes and EKU OIDs into friendly names, and flags templates that match the ESC1 style risk criteria.

## Features

- `cas` enumerates certificate authorities (`objectClass=pKIEnrollmentService`) with CA name, `dnsHostName` and distinguished name.
- `templates` enumerates certificate templates (`objectClass=pKICertificateTemplate`) and decodes `cn`, `displayName`, `msPKI-Enrollment-Flag`, `msPKI-Certificate-Name-Flag`, `msPKI-RA-Application-Policies` and `pKIExtendedKeyUsage`.
- `risky` reports templates that match the documented ESC1 style criteria and exits with code 1 when at least one is found.
- `decode` decodes enrollment flag values, certificate name flag values and EKU OIDs completely offline, without contacting any server.
- Text and `--json` output, optional output file, banner suppression and color control.

## Install

```bash
go install github.com/fecailabs/adcsmap@latest
```

Build from a checkout:

```bash
go build ./...
```

Requires Go 1.23 or newer. There are no third-party dependencies.

## Usage

```bash
adcsmap cas --host dc01.corp.local -b "DC=corp,DC=local"
adcsmap templates --host dc01.corp.local -b "DC=corp,DC=local" --json
adcsmap risky --host dc01.corp.local -b "DC=corp,DC=local" -D "CN=svc,CN=Users,DC=corp,DC=local" -w 'S3cret!'
adcsmap decode --flags 0x2221 --eku 1.3.6.1.5.5.7.3.2,1.3.6.1.4.1.311.10.3.1
adcsmap -version
```

## Options

| Option | Description |
| --- | --- |
| `--host H` | Target domain controller (required for `cas`, `templates`, `risky`) |
| `--port N` | LDAP port, default `389` |
| `-b BASE` | LDAP base DN (required for `cas`, `templates`, `risky`) |
| `-D DN` | Bind DN; anonymous bind when omitted |
| `-w PASS` | Bind password |
| `-t SECONDS` | Timeout in seconds, default `10`, applies to connect, bind and search |
| `--json` | Emit JSON output instead of text |
| `-o FILE` | Write results to `FILE` instead of stdout (banner suppressed, a note goes to stderr) |
| `-q` | Quiet mode: no banner and no status notes; errors are still printed |
| `-nc` | Disable colored output |
| `--flags V` | `decode` only: `msPKI-Enrollment-Flag` value, hex or decimal |
| `--nameflags V` | `decode` only: `msPKI-Certificate-Name-Flag` value, hex or decimal |
| `--eku LIST` | `decode` only: comma separated EKU OIDs |
| `-version` | Print version and exit |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success, or no risky templates found in `risky` mode |
| `1` | `risky` mode found at least one risky template |
| `2` | Usage error (unknown mode, missing required flags, malformed decode input) |
| `3` | Operational error (connect, bind, search or protocol failure) |

## Risk criteria

A template is reported by `risky` when all three documented conditions hold at once:

1. **Enrollee supplies subject.** The `msPKI-Certificate-Name-Flag` attribute has `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` (0x1) set, so the requester chooses the certificate subject ([MS-CRTD] 2.28, [MS-WCCE] 3.2.2.6.2.1.4.5.9).
2. **No manager approval.** The `msPKI-Enrollment-Flag` attribute does not have `CT_FLAG_PEND_ALL_REQUESTS` (0x2) set, so issuance is not gated by a CA manager ([MS-WCCE] 3.2.2.6.2.1.4.5.6).
3. **Client authentication EKU.** `pKIExtendedKeyUsage` contains `1.3.6.1.5.5.7.3.2` (Client Authentication), making any forged subject usable for domain authentication.

Flag values are read from the Active Directory attributes exactly as documented; adcsmap does not invent bit assignments. `templates` mode requests `msPKI-Certificate-Name-Flag` in addition to the attributes it decodes, because the enrollee-supplies-subject bit lives there. Empty `pKIExtendedKeyUsage` (a template valid for all purposes) is intentionally not flagged; assessors should review such templates manually.

### Supported flag bits

`msPKI-Enrollment-Flag`: `INCLUDE_SYMMETRIC_ALGORITHMS` (0x1), `PEND_ALL_REQUESTS` (0x2), `PUBLISH_TO_KRA_CONTAINER` (0x4), `PUBLISH_TO_DS` (0x8), `AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE` (0x10), `AUTO_ENROLLMENT` (0x20), `PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT` (0x40), `DOMAIN_AUTHENTICATION_NOT_REQUIRED` (0x80), `USER_INTERACTION_REQUIRED` (0x100), `ADD_TEMPLATE_NAME` (0x200), `REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE` (0x400), `ALLOW_ENROLL_ON_BEHALF_OF` (0x800), `ADD_OCSP_NOCHECK` (0x1000), `ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL` (0x2000), `NOREVOCATIONINFOINISSUEDCERTS` (0x4000), `INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS` (0x8000), `ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT` (0x10000), `ISSUANCE_POLICIES_FROM_REQUEST` (0x20000), `SKIP_AUTO_RENEWAL` (0x40000), `NO_SECURITY_EXTENSION` (0x80000).

`msPKI-Certificate-Name-Flag`: `ENROLLEE_SUPPLIES_SUBJECT` (0x1), `OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME` (0x8), `ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME` (0x10000), `SUBJECT_ALT_REQUIRE_DOMAIN_DNS` (0x400000), `SUBJECT_ALT_REQUIRE_SPN` (0x800000), `SUBJECT_ALT_REQUIRE_DIRECTORY_GUID` (0x1000000), `SUBJECT_ALT_REQUIRE_UPN` (0x2000000), `SUBJECT_ALT_REQUIRE_EMAIL` (0x4000000), `SUBJECT_ALT_REQUIRE_DNS` (0x8000000), `SUBJECT_REQUIRE_DNS_AS_CN` (0x10000000), `SUBJECT_REQUIRE_EMAIL` (0x20000000), `SUBJECT_REQUIRE_COMMON_NAME` (0x40000000), `SUBJECT_REQUIRE_DIRECTORY_PATH` (0x80000000).

Recognized EKU OIDs include Client Authentication, Server Authentication, Code Signing, Email Protection, Time Stamping, OCSP Signing, Any Extended Key Usage, PKINIT Client Authentication, PKINIT KDC, Smart Card Logon, Certificate Request Agent, Microsoft Trust List Signing, Encrypting File System, File Recovery, Document Signing and Document Encryption. Unknown OIDs are rendered as raw dotted strings.

## Output

Text output is deterministic and column aligned. JSON output is indented and stable, so it can be diffed between runs. `templates --json` emits one object per template with `enrollment_flags`, `enrollment_flag_names`, `name_flags`, `name_flag_names`, `ra_application_policies`, `extended_key_usages` and a `risky` verdict. `risky --json` emits one object per finding with a `reasons` array.

## Development

```bash
gofmt -l .
go vet ./...
go test ./...
```

All tests are deterministic and run offline; end-to-end tests talk to an in-process fake LDAP server on a loopback port. The LDAPv3 wire format implementation lives in `internal/ber`, `internal/message`, `internal/bind` and `internal/search`; template decoding and risk logic live in `internal/template`; presentation lives in `internal/output`; orchestration lives in `internal/cli`.

## Scope

adcsmap is for authorised security testing and research only. Only use it against systems you own or are explicitly permitted to assess. You are responsible for complying with all applicable laws and with the rules of engagement for your assessment.

## License

MIT, see [LICENSE](LICENSE).
