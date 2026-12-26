package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/adcsmap/internal/banner"
	"github.com/fecailabs/adcsmap/internal/search"
	"github.com/fecailabs/adcsmap/internal/template"
)

const (
	ansiRed   = "\x1b[31m"
	ansiReset = "\x1b[0m"
)

type Options struct {
	Out   io.Writer
	Errs  io.Writer
	JSON  bool
	Quiet bool
	Color bool
}

type EKU struct {
	OID  string
	Name string
}

type DecodeResult struct {
	Flags         uint32
	HaveFlags     bool
	NameFlags     uint32
	HaveNameFlags bool
	EKUs          []EKU
}

func Banner(o Options) error {
	if o.Quiet || o.JSON {
		return nil
	}
	return banner.Print(o.Out, o.Color)
}

func Info(o Options, format string, args ...any) {
	if o.Quiet {
		return
	}
	fmt.Fprintf(o.Errs, format+"\n", args...)
}

func Fail(o Options, format string, args ...any) {
	fmt.Fprintf(o.Errs, format+"\n", args...)
}

func writeJSON(o Options, v any) error {
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(o.Out, "%s\n", encoded)
	return err
}

func ekuItems(oids []string) []EKU {
	items := make([]EKU, 0, len(oids))
	for _, oid := range oids {
		items = append(items, EKU{OID: oid, Name: template.EKUName(oid)})
	}
	return items
}

type caJSON struct {
	Name string `json:"name"`
	Host string `json:"dns_hostname"`
	DN   string `json:"dn"`
}

type ekuJSON struct {
	OID  string `json:"oid"`
	Name string `json:"name"`
}

type templateJSON struct {
	DN                  string    `json:"dn"`
	CN                  string    `json:"cn"`
	DisplayName         string    `json:"display_name"`
	EnrollmentFlags     string    `json:"enrollment_flags"`
	EnrollmentFlagNames []string  `json:"enrollment_flag_names"`
	NameFlags           string    `json:"name_flags"`
	NameFlagNames       []string  `json:"name_flag_names"`
	RAPolicies          []ekuJSON `json:"ra_application_policies"`
	EKUs                []ekuJSON `json:"extended_key_usages"`
	Risky               bool      `json:"risky"`
}

type riskyJSON struct {
	DN          string   `json:"dn"`
	CN          string   `json:"cn"`
	DisplayName string   `json:"display_name"`
	Reasons     []string `json:"reasons"`
}

type decodeJSON struct {
	Flags               string    `json:"enrollment_flags,omitempty"`
	EnrollmentFlagNames []string  `json:"enrollment_flag_names,omitempty"`
	NameFlags           string    `json:"name_flags,omitempty"`
	NameFlagNames       []string  `json:"name_flag_names,omitempty"`
	EKUs                []ekuJSON `json:"ekus,omitempty"`
}

func toEkuJSON(items []EKU) []ekuJSON {
	out := make([]ekuJSON, 0, len(items))
	for _, e := range items {
		out = append(out, ekuJSON{OID: e.OID, Name: e.Name})
	}
	return out
}

func CAs(o Options, list []search.CA) error {
	if o.JSON {
		out := make([]caJSON, 0, len(list))
		for _, ca := range list {
			out = append(out, caJSON{Name: ca.Name, Host: ca.Host, DN: ca.DN})
		}
		return writeJSON(o, out)
	}
	headers := []string{"CA Name", "DNS Hostname", "Distinguished Name"}
	widths := []int{len(headers[0]), len(headers[1]), len(headers[2])}
	for _, ca := range list {
		widths[0] = max(widths[0], len(ca.Name))
		widths[1] = max(widths[1], len(ca.Host))
		widths[2] = max(widths[2], len(ca.DN))
	}
	fmt.Fprintf(o.Out, "%-*s  %-*s  %s\n", widths[0], headers[0], widths[1], headers[1], headers[2])
	for _, ca := range list {
		fmt.Fprintf(o.Out, "%-*s  %-*s  %s\n", widths[0], ca.Name, widths[1], ca.Host, ca.DN)
	}
	return nil
}

func templateBlock(o Options, t template.Template) error {
	fmt.Fprintf(o.Out, "CN: %s\n", t.CN)
	labels := []string{"Display Name:", "DN:", "Enrollment Flags:", "Name Flags:", "RA Application Policies:", "Extended Key Usages:"}
	enroll := template.FormatFlags(t.EnrollmentFlags)
	if names := t.EnrollmentFlagNames(); len(names) > 0 {
		enroll += " " + strings.Join(names, ", ")
	}
	nameF := template.FormatFlags(t.NameFlags)
	if names := t.NameFlagNames(); len(names) > 0 {
		nameF += " " + strings.Join(names, ", ")
	}
	values := []string{
		t.DisplayName,
		t.DN,
		enroll,
		nameF,
		strings.Join(ekuDisplayList(t.RAPolicies), ", "),
		strings.Join(ekuDisplayList(t.EKUs), ", "),
	}
	if len(values[1]) == 0 {
		values[1] = "(unknown)"
	}
	for i, label := range labels {
		fmt.Fprintf(o.Out, "  %-26s %s\n", label, values[i])
	}
	return nil
}

func ekuDisplayList(oids []string) []string {
	out := make([]string, 0, len(oids))
	for _, oid := range oids {
		out = append(out, template.EKUDisplay(oid))
	}
	if len(out) == 0 {
		out = append(out, "(none)")
	}
	return out
}

func Templates(o Options, list []template.Template) error {
	if o.JSON {
		out := make([]templateJSON, 0, len(list))
		for _, t := range list {
			out = append(out, templateJSON{
				DN:                  t.DN,
				CN:                  t.CN,
				DisplayName:         t.DisplayName,
				EnrollmentFlags:     template.FormatFlags(t.EnrollmentFlags),
				EnrollmentFlagNames: t.EnrollmentFlagNames(),
				NameFlags:           template.FormatFlags(t.NameFlags),
				NameFlagNames:       t.NameFlagNames(),
				RAPolicies:          toEkuJSON(ekuItems(t.RAPolicies)),
				EKUs:                toEkuJSON(ekuItems(t.EKUs)),
				Risky:               t.RiskyDisplay(),
			})
		}
		return writeJSON(o, out)
	}
	for _, t := range list {
		if err := templateBlock(o, t); err != nil {
			return err
		}
	}
	return nil
}

func Risky(o Options, list []template.Template) error {
	if o.JSON {
		out := make([]riskyJSON, 0, len(list))
		for _, t := range list {
			_, reasons := t.Risky()
			out = append(out, riskyJSON{DN: t.DN, CN: t.CN, DisplayName: t.DisplayName, Reasons: reasons})
		}
		return writeJSON(o, out)
	}
	if len(list) == 0 {
		fmt.Fprintln(o.Out, "no risky certificate templates found")
		return nil
	}
	label := "risky certificate templates found"
	if len(list) == 1 {
		label = "risky certificate template found"
	}
	fmt.Fprintf(o.Out, "%d %s\n", len(list), label)
	for _, t := range list {
		prefix := "RISKY:"
		if o.Color {
			prefix = ansiRed + prefix + ansiReset
		}
		fmt.Fprintf(o.Out, "%s %s (%s)\n", prefix, t.CN, t.DisplayName)
		_, reasons := t.Risky()
		for _, r := range reasons {
			fmt.Fprintf(o.Out, "  - %s\n", r)
		}
	}
	return nil
}

func Decode(o Options, res DecodeResult) error {
	if o.JSON {
		out := decodeJSON{EKUs: toEkuJSON(res.EKUs)}
		if res.HaveFlags {
			out.Flags = template.FormatFlags(res.Flags)
			out.EnrollmentFlagNames = template.DecodeEnrollmentFlags(res.Flags)
		}
		if res.HaveNameFlags {
			out.NameFlags = template.FormatFlags(res.NameFlags)
			out.NameFlagNames = template.DecodeNameFlags(res.NameFlags)
		}
		return writeJSON(o, out)
	}
	if res.HaveFlags {
		fmt.Fprintf(o.Out, "Enrollment Flags %s:\n", template.FormatFlags(res.Flags))
		for _, bit := range template.FlagBits(res.Flags) {
			fmt.Fprintf(o.Out, "  - 0x%08x %s\n", bit, bitName(template.DecodeEnrollmentFlags(bit), bit))
		}
	}
	if res.HaveNameFlags {
		fmt.Fprintf(o.Out, "Name Flags %s:\n", template.FormatFlags(res.NameFlags))
		for _, bit := range template.FlagBits(res.NameFlags) {
			fmt.Fprintf(o.Out, "  - 0x%08x %s\n", bit, bitName(template.DecodeNameFlags(bit), bit))
		}
	}
	if len(res.EKUs) > 0 {
		fmt.Fprintf(o.Out, "EKUs:\n")
		for _, e := range res.EKUs {
			fmt.Fprintf(o.Out, "  - %s %s\n", e.OID, e.Name)
		}
	}
	return nil
}

func bitName(names []string, bit uint32) string {
	if len(names) > 0 {
		return names[0]
	}
	return fmt.Sprintf("BIT_0x%08x", bit)
}
