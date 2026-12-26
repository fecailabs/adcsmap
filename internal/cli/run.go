package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fecailabs/adcsmap/internal/output"
	"github.com/fecailabs/adcsmap/internal/search"
	"github.com/fecailabs/adcsmap/internal/template"
)

var casAttributes = []string{"cn", "dnsHostName"}

var templateAttributes = []string{
	"cn",
	"displayName",
	template.AttrEnrollmentFlag,
	template.AttrNameFlag,
	template.AttrRAPolicies,
	template.AttrExtendedEKU,
}

func resultWriter(o Options, stdout io.Writer) (io.Writer, io.Closer, error) {
	if o.OutPath == "" {
		return stdout, nil, nil
	}
	f, err := os.Create(o.OutPath)
	if err != nil {
		return nil, nil, fmt.Errorf("create output file %s: %w", o.OutPath, err)
	}
	return f, f, nil
}

func Run(o Options, out output.Options) int {
	if err := output.Banner(out); err != nil {
		return ExitError
	}
	if o.Mode == ModeDecode {
		return runDecode(o, out)
	}
	return runLDAP(o, out)
}

func runDecode(o Options, out output.Options) int {
	res := output.DecodeResult{}
	if o.FlagHex != "" {
		v, err := template.ParseFlagString(o.FlagHex)
		if err != nil {
			output.Fail(out, "adcsmap: --flags: %v", err)
			return ExitUsage
		}
		res.Flags = v
		res.HaveFlags = true
	}
	if o.NameFlagHex != "" {
		v, err := template.ParseFlagString(o.NameFlagHex)
		if err != nil {
			output.Fail(out, "adcsmap: --nameflags: %v", err)
			return ExitUsage
		}
		res.NameFlags = v
		res.HaveNameFlags = true
	}
	if o.EKUList != "" {
		for _, part := range strings.Split(o.EKUList, ",") {
			oid := strings.TrimSpace(part)
			if oid == "" {
				continue
			}
			res.EKUs = append(res.EKUs, output.EKU{OID: oid, Name: template.EKUName(oid)})
		}
	}
	if err := output.Decode(out, res); err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	return ExitOK
}

func runLDAP(o Options, out output.Options) int {
	sess, err := dial(o)
	if err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	defer sess.close()
	if err := sess.bind(o); err != nil {
		output.Fail(out, "adcsmap: bind: %v", err)
		return ExitError
	}
	value := search.ValueEnrollmentSvc
	attrs := casAttributes
	if o.Mode != ModeCAS {
		value = search.ValueTemplate
		attrs = templateAttributes
	}
	entries, err := sess.search(o, value, attrs)
	if err != nil {
		output.Fail(out, "adcsmap: search: %v", err)
		return ExitError
	}
	switch o.Mode {
	case ModeCAS:
		return renderCAs(out, entries)
	case ModeTemplate:
		return renderTemplates(out, entries)
	case ModeRisky:
		return renderRisky(out, entries)
	}
	return ExitError
}

func renderCAs(out output.Options, entries []search.Entry) int {
	list := make([]search.CA, 0, len(entries))
	for _, e := range entries {
		list = append(list, search.ParseCA(e))
	}
	if err := output.CAs(out, list); err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	return ExitOK
}

func renderTemplates(out output.Options, entries []search.Entry) int {
	list := make([]template.Template, 0, len(entries))
	for _, e := range entries {
		t, err := template.FromEntry(e)
		if err != nil {
			output.Fail(out, "adcsmap: %v", err)
			return ExitError
		}
		list = append(list, t)
	}
	if err := output.Templates(out, list); err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	return ExitOK
}

func renderRisky(out output.Options, entries []search.Entry) int {
	list, err := decodeTemplates(entries)
	if err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	risky := template.RiskyTemplates(list)
	if err := output.Risky(out, risky); err != nil {
		output.Fail(out, "adcsmap: %v", err)
		return ExitError
	}
	if len(risky) > 0 {
		return ExitRisky
	}
	return ExitOK
}

func decodeTemplates(entries []search.Entry) ([]template.Template, error) {
	list := make([]template.Template, 0, len(entries))
	for _, e := range entries {
		t, err := template.FromEntry(e)
		if err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	return list, nil
}
