package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/fecailabs/adcsmap/internal/search"
)

func e2eArgs(mode string, port int, extra ...string) []string {
	args := []string{mode, "--host", "127.0.0.1", "--port", strconv.Itoa(port), "-b", "DC=corp,DC=local", "-nc", "-q"}
	return append(args, extra...)
}

func listenClosedPort(t *testing.T) (int, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

type templateOut struct {
	CN              string   `json:"cn"`
	DisplayName     string   `json:"display_name"`
	EnrollmentFlags string   `json:"enrollment_flags"`
	NameFlags       string   `json:"name_flags"`
	EKUs            []ekuOut `json:"extended_key_usages"`
	RAPolicies      []ekuOut `json:"ra_application_policies"`
	Risky           bool     `json:"risky"`
}

type ekuOut struct {
	OID  string `json:"oid"`
	Name string `json:"name"`
}

type riskyOut struct {
	CN      string   `json:"cn"`
	Reasons []string `json:"reasons"`
}

type caOut struct {
	Name string `json:"name"`
	Host string `json:"dns_hostname"`
	DN   string `json:"dn"`
}

func TestEndToEndCAS(t *testing.T) {
	server := newFakeLDAP(t, 0, []search.Entry{caServerEntry}, nil)
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("cas", server.port(t)), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"CORP-CA", "ca.corp.local", "CN=CORP-CA,CN=Enrollment Services,DC=corp,DC=local"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q: %q", want, out)
		}
	}
}

func TestEndToEndCASJSON(t *testing.T) {
	server := newFakeLDAP(t, 0, []search.Entry{caServerEntry}, nil)
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("cas", server.port(t), "--json"), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	var parsed []caOut
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("json: %v (%q)", err, stdout.String())
	}
	if len(parsed) != 1 || parsed[0].Name != "CORP-CA" || parsed[0].Host != "ca.corp.local" {
		t.Errorf("parsed = %+v", parsed)
	}
}

func TestEndToEndTemplatesJSON(t *testing.T) {
	server := newFakeLDAP(t, 0, nil, []search.Entry{benignTemplateEntry(t), riskyTemplateEntry(t)})
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("templates", server.port(t), "--json"), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
	var parsed []templateOut
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("json: %v (%q)", err, stdout.String())
	}
	if len(parsed) != 2 {
		t.Fatalf("templates = %d, want 2", len(parsed))
	}
	byCN := map[string]templateOut{}
	for _, tm := range parsed {
		byCN[tm.CN] = tm
	}
	benign, ok := byCN["User"]
	if !ok {
		t.Fatalf("missing User template: %+v", parsed)
	}
	if benign.Risky {
		t.Errorf("User template flagged risky: %+v", benign)
	}
	if benign.EnrollmentFlags != "0x21" {
		t.Errorf("User enrollment flags = %q", benign.EnrollmentFlags)
	}
	foundClientAuth := false
	for _, e := range benign.EKUs {
		if e.OID == "1.3.6.1.5.5.7.3.2" && e.Name == "Client Authentication" {
			foundClientAuth = true
		}
	}
	if !foundClientAuth {
		t.Errorf("User ekus = %+v", benign.EKUs)
	}
	risky, ok := byCN["ESC1Lab"]
	if !ok {
		t.Fatalf("missing ESC1Lab template: %+v", parsed)
	}
	if !risky.Risky {
		t.Errorf("ESC1Lab not flagged risky: %+v", risky)
	}
	if risky.NameFlags != "0x1" {
		t.Errorf("ESC1Lab name flags = %q", risky.NameFlags)
	}
	if len(risky.RAPolicies) != 1 || risky.RAPolicies[0].Name != "Certificate Request Agent" {
		t.Errorf("ESC1Lab ra policies = %+v", risky.RAPolicies)
	}
}

func TestEndToEndTemplatesText(t *testing.T) {
	server := newFakeLDAP(t, 0, nil, []search.Entry{benignTemplateEntry(t)})
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("templates", server.port(t)), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	out := stdout.String()
	for _, want := range []string{
		"CN: User",
		"0x21 INCLUDE_SYMMETRIC_ALGORITHMS, AUTO_ENROLLMENT",
		"Extended Key Usages:       Server Authentication, Client Authentication",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q: %q", want, out)
		}
	}
}

func TestEndToEndRiskyExitsOne(t *testing.T) {
	server := newFakeLDAP(t, 0, nil, []search.Entry{benignTemplateEntry(t), riskyTemplateEntry(t), mitigatedTemplateEntry(t)})
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("risky", server.port(t)), &stdout, &stderr)
	if code != ExitRisky {
		t.Fatalf("exit = %d, want %d, stderr = %q", code, ExitRisky, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "1 risky certificate template found") {
		t.Errorf("summary missing: %q", out)
	}
	if !strings.Contains(out, "RISKY: ESC1Lab (ESC1 Lab)") {
		t.Errorf("risky line missing: %q", out)
	}
	if strings.Contains(out, "EscalateGuard") || strings.Contains(out, "User ") {
		t.Errorf("non risky templates leaked into risky output: %q", out)
	}
}

func TestEndToEndRiskyNoneExitsZero(t *testing.T) {
	server := newFakeLDAP(t, 0, nil, []search.Entry{benignTemplateEntry(t), mitigatedTemplateEntry(t)})
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("risky", server.port(t)), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	if stdout.String() != "no risky certificate templates found\n" {
		t.Errorf("output = %q", stdout.String())
	}
}

func TestEndToEndRiskyJSON(t *testing.T) {
	server := newFakeLDAP(t, 0, nil, []search.Entry{riskyTemplateEntry(t)})
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("risky", server.port(t), "--json"), &stdout, &stderr)
	if code != ExitRisky {
		t.Fatalf("exit = %d", code)
	}
	var parsed []riskyOut
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("json: %v (%q)", err, stdout.String())
	}
	if len(parsed) != 1 || parsed[0].CN != "ESC1Lab" || len(parsed[0].Reasons) != 3 {
		t.Errorf("parsed = %+v", parsed)
	}
}

func TestEndToEndBindRejected(t *testing.T) {
	server := newFakeLDAP(t, 49, nil, nil)
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("cas", server.port(t)), &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "invalidCredentials") {
		t.Errorf("stderr = %q", stderr.String())
	}
}

func TestEndToEndConnectRefused(t *testing.T) {
	port, err := listenClosedPort(t)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := Main(e2eArgs("cas", port), &stdout, &stderr)
	if code != ExitError {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "connect") {
		t.Errorf("stderr = %q", stderr.String())
	}
}
