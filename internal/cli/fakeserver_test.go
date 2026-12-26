package cli

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/bind"
	"github.com/fecailabs/adcsmap/internal/message"
	"github.com/fecailabs/adcsmap/internal/search"
)

type fakeLDAP struct {
	ln       net.Listener
	bindCode int64
	cas      []search.Entry
	template []search.Entry
}

func newFakeLDAP(t *testing.T, bindCode int64, cas, tmpl []search.Entry) *fakeLDAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeLDAP{ln: ln, bindCode: bindCode, cas: cas, template: tmpl}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *fakeLDAP) port(t *testing.T) int {
	t.Helper()
	return s.ln.Addr().(*net.TCPAddr).Port
}

func (s *fakeLDAP) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeLDAP) handle(conn net.Conn) {
	defer conn.Close()
	mc := message.NewConn(conn, 5*time.Second)
	for {
		id, tag, content, err := mc.Receive()
		if err != nil {
			return
		}
		switch tag {
		case message.AppBindRequest:
			res, err := bind.EncodeResponse(message.Result{Code: s.bindCode})
			if err != nil {
				return
			}
			if err := mc.Reply(id, message.AppBindResponse, res); err != nil {
				return
			}
		case message.AppSearchRequest:
			value, err := filterValue(content)
			if err != nil {
				return
			}
			for _, entry := range s.pick(value) {
				raw, err := search.EncodeEntry(entry)
				if err != nil {
					return
				}
				if err := mc.Reply(id, message.AppSearchResultEntry, raw); err != nil {
					return
				}
			}
			done, err := search.EncodeDone(message.Result{Code: 0})
			if err != nil {
				return
			}
			if err := mc.Reply(id, message.AppSearchResultDone, done); err != nil {
				return
			}
		case message.AppUnbindRequest:
			return
		default:
			return
		}
	}
}

func (s *fakeLDAP) pick(value string) []search.Entry {
	switch value {
	case search.ValueEnrollmentSvc:
		return s.cas
	case search.ValueTemplate:
		return s.template
	}
	return nil
}

func filterValue(content []byte) (string, error) {
	rest := content
	var filter ber.TLV
	fields := 0
	for len(rest) > 0 {
		t, err := ber.Decode(rest)
		if err != nil {
			return "", err
		}
		if fields == 6 {
			filter = t
		}
		fields++
		rest = rest[len(t.Bytes):]
	}
	if fields < 7 {
		return "", fmt.Errorf("fake server: search request has %d fields", fields)
	}
	kids, err := ber.Children(filter)
	if err != nil {
		return "", err
	}
	if len(kids) != 2 {
		return "", fmt.Errorf("fake server: unexpected filter shape")
	}
	return kids[1].String()
}

var caServerEntry = search.Entry{
	DN: "CN=CORP-CA,CN=Enrollment Services,DC=corp,DC=local",
	Attrs: []search.Attr{
		{Name: "cn", Values: [][]byte{[]byte("CORP-CA")}},
		{Name: "dnsHostName", Values: [][]byte{[]byte("ca.corp.local")}},
	},
}

func clientAuthValue(t *testing.T) []byte {
	t.Helper()
	return mustOIDBytes(t, "1.3.6.1.5.5.7.3.2")
}

func serverAuthValue(t *testing.T) []byte {
	t.Helper()
	return mustOIDBytes(t, "1.3.6.1.5.5.7.3.1")
}

func mustOIDBytes(t *testing.T, dotted string) []byte {
	t.Helper()
	b, err := ber.EncodeOID(dotted)
	if err != nil {
		t.Fatalf("EncodeOID(%s): %v", dotted, err)
	}
	return b
}

func benignTemplateEntry(t *testing.T) search.Entry {
	t.Helper()
	return search.Entry{
		DN: "CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		Attrs: []search.Attr{
			{Name: "cn", Values: [][]byte{[]byte("User")}},
			{Name: "displayName", Values: [][]byte{[]byte("User")}},
			{Name: "msPKI-Enrollment-Flag", Values: [][]byte{[]byte("33")}},
			{Name: "msPKI-Certificate-Name-Flag", Values: [][]byte{[]byte("0")}},
			{Name: "pKIExtendedKeyUsage", Values: [][]byte{serverAuthValue(t), clientAuthValue(t)}},
		},
	}
}

func riskyTemplateEntry(t *testing.T) search.Entry {
	t.Helper()
	return search.Entry{
		DN: "CN=ESC1Lab,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local",
		Attrs: []search.Attr{
			{Name: "cn", Values: [][]byte{[]byte("ESC1Lab")}},
			{Name: "displayName", Values: [][]byte{[]byte("ESC1 Lab")}},
			{Name: "msPKI-Enrollment-Flag", Values: [][]byte{[]byte("32")}},
			{Name: "msPKI-Certificate-Name-Flag", Values: [][]byte{[]byte("1")}},
			{Name: "msPKI-RA-Application-Policies", Values: [][]byte{[]byte("1.3.6.1.4.1.311.20.2.1")}},
			{Name: "pKIExtendedKeyUsage", Values: [][]byte{clientAuthValue(t)}},
		},
	}
}

func mitigatedTemplateEntry(t *testing.T) search.Entry {
	t.Helper()
	entry := riskyTemplateEntry(t)
	entry.DN = "CN=EscalateGuard,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
	for i := range entry.Attrs {
		if strings.EqualFold(entry.Attrs[i].Name, "cn") {
			entry.Attrs[i].Values = [][]byte{[]byte("EscalateGuard")}
		}
		if strings.EqualFold(entry.Attrs[i].Name, "displayName") {
			entry.Attrs[i].Values = [][]byte{[]byte("Escalate Guard")}
		}
		if strings.EqualFold(entry.Attrs[i].Name, "msPKI-Enrollment-Flag") {
			entry.Attrs[i].Values = [][]byte{[]byte("34")}
		}
	}
	return entry
}
