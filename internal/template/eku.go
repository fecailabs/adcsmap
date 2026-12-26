package template

import (
	"encoding/hex"
	"unicode/utf8"

	"github.com/fecailabs/adcsmap/internal/ber"
)

const ClientAuthOID = "1.3.6.1.5.5.7.3.2"

const ServerAuthOID = "1.3.6.1.5.5.7.3.1"

var ekuNames = map[string]string{
	"1.3.6.1.5.5.7.3.1":        "Server Authentication",
	"1.3.6.1.5.5.7.3.2":        "Client Authentication",
	"1.3.6.1.5.5.7.3.3":        "Code Signing",
	"1.3.6.1.5.5.7.3.4":        "Email Protection",
	"1.3.6.1.5.5.7.3.8":        "Time Stamping",
	"1.3.6.1.5.5.7.3.9":        "OCSP Signing",
	"2.5.29.37.0":              "Any Extended Key Usage",
	"1.3.6.1.5.2.3.4":          "PKINIT Client Authentication",
	"1.3.6.1.5.2.3.5":          "PKINIT KDC",
	"1.3.6.1.4.1.311.20.2.2":   "Smart Card Logon",
	"1.3.6.1.4.1.311.20.2.1":   "Certificate Request Agent",
	"1.3.6.1.4.1.311.10.3.1":   "Microsoft Trust List Signing",
	"1.3.6.1.4.1.311.10.3.4":   "Encrypting File System",
	"1.3.6.1.4.1.311.10.3.4.1": "File Recovery",
	"1.3.6.1.4.1.311.10.3.12":  "Document Signing",
	"1.3.6.1.4.1.311.80.1":     "Document Encryption",
}

func EKUName(oid string) string {
	if name, ok := ekuNames[oid]; ok {
		return name
	}
	return ""
}

func DecodeOIDValues(raw [][]byte) []string {
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		out = append(out, decodeOIDValue(v))
	}
	return out
}

func decodeOIDValue(v []byte) string {
	if len(v) > 0 && utf8.Valid(v) && asciiDotted(string(v)) {
		return string(v)
	}
	if dotted, err := ber.DecodeOID(v); err == nil {
		return dotted
	}
	return "0x" + hex.EncodeToString(v)
}

func asciiDotted(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	_, err := ber.EncodeOID(s)
	return err == nil
}

func EKUDisplay(oid string) string {
	if name := EKUName(oid); name != "" {
		return name
	}
	return oid
}
