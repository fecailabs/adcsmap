package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/fecailabs/adcsmap/internal/banner"
	"github.com/fecailabs/adcsmap/internal/output"
)

const (
	ExitOK    = 0
	ExitRisky = 1
	ExitUsage = 2
	ExitError = 3
)

const (
	ModeCAS      = "cas"
	ModeTemplate = "templates"
	ModeRisky    = "risky"
	ModeDecode   = "decode"
)

var modes = []string{ModeCAS, ModeTemplate, ModeRisky, ModeDecode}

type Options struct {
	Mode        string
	Host        string
	Port        int
	Base        string
	BindDN      string
	Password    string
	Timeout     int
	JSON        bool
	Quiet       bool
	NoColor     bool
	OutPath     string
	FlagHex     string
	NameFlagHex string
	EKUList     string
	Version     bool
}

var valueFlags = map[string]bool{
	"host": true, "port": true, "b": true, "D": true, "w": true,
	"t": true, "o": true, "flags": true, "nameflags": true, "eku": true,
}

func knownMode(s string) bool {
	for _, m := range modes {
		if m == s {
			return true
		}
	}
	return false
}

func splitMode(args []string) (string, []string) {
	expectValue := false
	for i, arg := range args {
		if expectValue {
			expectValue = false
			continue
		}
		if strings.HasPrefix(arg, "-") {
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if valueFlags[name] {
				expectValue = true
			}
			continue
		}
		rest := append(append([]string{}, args[:i]...), args[i+1:]...)
		return arg, rest
	}
	return "", args
}

func Parse(args []string) (Options, error) {
	o := Options{}
	mode, rest := splitMode(args)
	fs := flag.NewFlagSet("adcsmap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&o.Host, "host", "", "domain controller or CA host")
	fs.IntVar(&o.Port, "port", 389, "LDAP port")
	fs.StringVar(&o.Base, "b", "", "LDAP base DN")
	fs.StringVar(&o.BindDN, "D", "", "bind DN (anonymous when empty)")
	fs.StringVar(&o.Password, "w", "", "bind password")
	fs.IntVar(&o.Timeout, "t", 10, "timeout in seconds")
	fs.BoolVar(&o.JSON, "json", false, "emit JSON output")
	fs.BoolVar(&o.Quiet, "q", false, "suppress banner and status output")
	fs.BoolVar(&o.NoColor, "nc", false, "disable colored output")
	fs.StringVar(&o.OutPath, "o", "", "write results to file")
	fs.StringVar(&o.FlagHex, "flags", "", "enrollment flags value for decode mode")
	fs.StringVar(&o.NameFlagHex, "nameflags", "", "certificate name flags value for decode mode")
	fs.StringVar(&o.EKUList, "eku", "", "comma separated EKU OIDs for decode mode")
	fs.BoolVar(&o.Version, "version", false, "print version and exit")
	if err := fs.Parse(rest); err != nil {
		return o, fmt.Errorf("invalid flags: %w", err)
	}
	o.Mode = mode
	if o.Version {
		return o, nil
	}
	if mode == "" {
		return o, errors.New("missing mode, expected one of: " + strings.Join(modes, ", "))
	}
	if !knownMode(mode) {
		return o, fmt.Errorf("unknown mode %q, expected one of: %s", mode, strings.Join(modes, ", "))
	}
	if o.Port < 1 || o.Port > 65535 {
		return o, fmt.Errorf("invalid port %s", strconv.Itoa(o.Port))
	}
	if o.Timeout < 1 {
		return o, errors.New("timeout must be at least one second")
	}
	if mode != ModeDecode {
		if o.Host == "" {
			return o, errors.New("--host is required for " + mode)
		}
		if o.Base == "" {
			return o, errors.New("-b base DN is required for " + mode)
		}
		return o, nil
	}
	if o.FlagHex == "" && o.NameFlagHex == "" && o.EKUList == "" {
		return o, errors.New("decode needs at least one of --flags, --nameflags or --eku")
	}
	return o, nil
}

func Usage() string {
	var sb strings.Builder
	sb.WriteString("usage: adcsmap <mode> [flags]\n\n")
	sb.WriteString("modes:\n")
	sb.WriteString("  cas        enumerate certificate authorities\n")
	sb.WriteString("  templates  enumerate certificate templates with decoded attributes\n")
	sb.WriteString("  risky      list templates matching the ESC1 style risk criteria\n")
	sb.WriteString("  decode     decode enrollment flags, name flags and EKU OIDs offline\n\n")
	sb.WriteString("flags:\n")
	sb.WriteString("  --host H        target domain controller (required for cas, templates, risky)\n")
	sb.WriteString("  --port N        LDAP port, default 389\n")
	sb.WriteString("  -b BASE         LDAP base DN (required for cas, templates, risky)\n")
	sb.WriteString("  -D DN           bind DN, anonymous bind when omitted\n")
	sb.WriteString("  -w PASS         bind password\n")
	sb.WriteString("  -t SECONDS      timeout, default 10\n")
	sb.WriteString("  --json          JSON output\n")
	sb.WriteString("  -o FILE         write results to file\n")
	sb.WriteString("  -q              quiet, suppress banner and status lines\n")
	sb.WriteString("  -nc             disable colored output\n")
	sb.WriteString("  --flags V       decode msPKI-Enrollment-Flag value (hex or decimal)\n")
	sb.WriteString("  --nameflags V   decode msPKI-Certificate-Name-Flag value (hex or decimal)\n")
	sb.WriteString("  --eku LIST      decode comma separated EKU OIDs\n")
	sb.WriteString("  -version        print version\n")
	return sb.String()
}

func Main(args []string, stdout, stderr io.Writer) int {
	o, err := Parse(args)
	if err != nil {
		fmt.Fprintf(stderr, "adcsmap: %v\n\n%s", err, Usage())
		return ExitUsage
	}
	if o.Version {
		fmt.Fprintf(stdout, "adcsmap %s\n", versionValue())
		return ExitOK
	}
	out := output.Options{
		Out:   stdout,
		Errs:  stderr,
		JSON:  o.JSON,
		Quiet: o.Quiet,
		Color: !o.NoColor,
	}
	writer, closer, err := resultWriter(o, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "adcsmap: %v\n", err)
		return ExitError
	}
	if closer != nil {
		defer closer.Close()
	}
	out.Out = writer
	code := Run(o, out)
	if code == ExitOK || code == ExitRisky {
		if o.OutPath != "" {
			output.Info(output.Options{Errs: stderr, Quiet: o.Quiet}, "results written to %s", o.OutPath)
		}
	}
	return code
}

func versionValue() string {
	return banner.Version
}
