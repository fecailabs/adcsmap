package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func TestParseFullFlagSet(t *testing.T) {
	args := []string{
		"cas",
		"--host", "dc1.corp.local",
		"--port", "636",
		"-b", "DC=corp,DC=local",
		"-D", "CN=svc",
		"-w", "secret",
		"-t", "5",
		"-o", "out.json",
		"-q",
		"-nc",
	}
	o, err := Parse(args)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if o.Mode != "cas" || o.Host != "dc1.corp.local" || o.Port != 636 {
		t.Errorf("options = %+v", o)
	}
	if o.Base != "DC=corp,DC=local" || o.BindDN != "CN=svc" || o.Password != "secret" {
		t.Errorf("options = %+v", o)
	}
	if o.Timeout != 5 || o.OutPath != "out.json" || !o.Quiet || !o.NoColor {
		t.Errorf("options = %+v", o)
	}
}

func TestParseDefaultsAndFlagsBeforeMode(t *testing.T) {
	o, err := Parse([]string{"--host", "dc1", "templates", "-b", "DC=x", "--json"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if o.Mode != "templates" || o.Port != 389 || o.Timeout != 10 {
		t.Errorf("options = %+v", o)
	}
	if !o.JSON {
		t.Errorf("json flag lost")
	}
}

func TestParseEqualsSyntax(t *testing.T) {
	o, err := Parse([]string{"decode", "--flags=0x2221", "--eku=1.3.6.1.5.5.7.3.2"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if o.FlagHex != "0x2221" || o.EKUList != "1.3.6.1.5.5.7.3.2" {
		t.Errorf("options = %+v", o)
	}
}

func TestParseUnknownModeError(t *testing.T) {
	_, err := Parse([]string{"frobnicate"})
	if err == nil {
		t.Fatalf("want error for unknown mode")
	}
	if !strings.Contains(err.Error(), "frobnicate") {
		t.Errorf("error = %v", err)
	}
	if !strings.Contains(err.Error(), "cas") || !strings.Contains(err.Error(), "decode") {
		t.Errorf("error should list modes: %v", err)
	}
}

func TestParseMissingModeError(t *testing.T) {
	if _, err := Parse([]string{"--host", "x"}); err == nil {
		t.Errorf("want error for missing mode")
	}
}

func TestParseNetworkModesRequireHostAndBase(t *testing.T) {
	if _, err := Parse([]string{"cas"}); err == nil {
		t.Errorf("want error for missing host and base")
	}
	if _, err := Parse([]string{"cas", "--host", "dc1"}); err == nil {
		t.Errorf("want error for missing base")
	}
	if _, err := Parse([]string{"templates", "-b", "DC=x"}); err == nil {
		t.Errorf("want error for missing host")
	}
}

func TestParseDecodeRequiresInput(t *testing.T) {
	if _, err := Parse([]string{"decode"}); err == nil {
		t.Errorf("want error when decode has no input values")
	}
}

func TestParseRejectsBadPortAndTimeout(t *testing.T) {
	if _, err := Parse([]string{"cas", "--host", "h", "-b", "b", "--port", "0"}); err == nil {
		t.Errorf("want error on port 0")
	}
	if _, err := Parse([]string{"cas", "--host", "h", "-b", "b", "-t", "0"}); err == nil {
		t.Errorf("want error on timeout 0")
	}
}

func TestParseVersionShortCircuit(t *testing.T) {
	o, err := Parse([]string{"-version"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !o.Version || o.Mode != "" {
		t.Errorf("options = %+v", o)
	}
}

func TestUsageListsModesAndFlags(t *testing.T) {
	u := Usage()
	for _, want := range []string{"cas", "templates", "risky", "decode", "--host", "-b", "--json", "-nc", "-version", "--flags", "--eku"} {
		if !strings.Contains(u, want) {
			t.Errorf("usage missing %q", want)
		}
	}
}

func TestMainPrintsVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"-version"}, &stdout, &stderr)
	if code != ExitOK {
		t.Errorf("exit = %d", code)
	}
	if stdout.String() != "adcsmap 0.1.0\n" {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestMainUnknownModeExitsTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"nope"}, &stdout, &stderr)
	if code != ExitUsage {
		t.Errorf("exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "unknown mode") || !strings.Contains(stderr.String(), "usage:") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestMainDecodeFlagsOffline(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"decode", "--flags", "0x2221", "-nc"}, &stdout, &stderr)
	if code != ExitOK {
		t.Errorf("exit = %d", code)
	}
	out := stdout.String()
	for _, want := range []string{
		"Enrollment Flags 0x2221:",
		"0x00000001 INCLUDE_SYMMETRIC_ALGORITHMS",
		"0x00000020 AUTO_ENROLLMENT",
		"0x00000200 ADD_TEMPLATE_NAME",
		"0x00002000 ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("decode output missing %q", want)
		}
	}
}

func TestMainDecodeNameFlagsAndEKUs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"decode", "--nameflags", "0x1", "--eku", "1.3.6.1.5.5.7.3.2,1.3.6.1.4.1.311.10.3.1,9.9.9.9", "-nc"}, &stdout, &stderr)
	if code != ExitOK {
		t.Errorf("exit = %d", code)
	}
	out := stdout.String()
	if !strings.Contains(out, "Name Flags 0x1:") || !strings.Contains(out, "ENROLLEE_SUPPLIES_SUBJECT") {
		t.Errorf("name flags missing: %q", out)
	}
	if !strings.Contains(out, "1.3.6.1.5.5.7.3.2 Client Authentication") {
		t.Errorf("eku names missing: %q", out)
	}
	if !strings.Contains(out, "1.3.6.1.4.1.311.10.3.1 Microsoft Trust List Signing") {
		t.Errorf("trust list eku missing: %q", out)
	}
	if !strings.Contains(out, "9.9.9.9 \n") {
		t.Errorf("unknown eku should render raw: %q", out)
	}
}

func TestMainDecodeJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"decode", "--flags", "0x2", "--json", "-nc", "-q"}, &stdout, &stderr)
	if code != ExitOK {
		t.Errorf("exit = %d", code)
	}
	if !strings.Contains(stdout.String(), "\"enrollment_flags\": \"0x2\"") {
		t.Errorf("json = %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "PEND_ALL_REQUESTS") {
		t.Errorf("json missing flag name: %q", stdout.String())
	}
}

func TestMainDecodeBadFlagsExitsTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Main([]string{"decode", "--flags", "bogus"}, &stdout, &stderr)
	if code != ExitUsage {
		t.Errorf("exit = %d", code)
	}
}

func TestMainOutputFile(t *testing.T) {
	path := t.TempDir() + "/results.json"
	var stdout, stderr bytes.Buffer
	code := Main([]string{"decode", "--flags", "0x1", "--eku", "1.3.6.1.5.5.7.3.2", "--json", "-o", path, "-nc"}, &stdout, &stderr)
	if code != ExitOK {
		t.Errorf("exit = %d", code)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout should be empty with -o: %q", stdout.String())
	}
	data := readTestFile(t, path)
	if !strings.Contains(data, "\"enrollment_flags\": \"0x1\"") || !strings.Contains(data, "Client Authentication") {
		t.Errorf("file = %q", data)
	}
	if !strings.Contains(stderr.String(), "results written to") {
		t.Errorf("stderr note = %q", stderr.String())
	}
}
