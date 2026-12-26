# Changelog

## 0.1.0

Initial release.

- `cas` mode enumerates certificate authorities over LDAPv3 with a self-contained BER codec.
- `templates` mode enumerates certificate templates and decodes enrollment flags, certificate name flags, RA application policies and extended key usages.
- `risky` mode flags templates with enrollee supplied subject, no manager approval and a client authentication EKU; exits 1 when a finding exists.
- `decode` mode decodes enrollment flag values, name flag values and EKU OIDs fully offline.
- Text and JSON output with `-o`, `-q`, `-nc`, `-version` flags and documented exit codes (0, 1, 2, 3).
- Deterministic offline test suite: BER exact vectors, bind and entry fixtures, risk logic combinations, CLI tests and an in-process fake LDAP server for end-to-end coverage.
