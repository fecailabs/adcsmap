package message

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/adcsmap/internal/ber"
)

func msgHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return b
}

func TestEncodeExactBindVector(t *testing.T) {
	body := msgHex(t, "02 01 03 04 00 80 00")
	got, err := Encode(1, AppBindRequest, body)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(got, msgHex(t, "30 0c 02 01 01 60 07 02 01 03 04 00 80 00")) {
		t.Errorf("Encode = %s", hex.EncodeToString(got))
	}
}

func TestEncodeResultAndParseRoundTrip(t *testing.T) {
	in := Result{Code: 49, MatchedDN: "DC=corp,DC=local", Diagnostic: "Invalid credentials"}
	raw, err := EncodeResult(in)
	if err != nil {
		t.Fatalf("EncodeResult: %v", err)
	}
	out, err := ParseResult(raw)
	if err != nil {
		t.Fatalf("ParseResult: %v", err)
	}
	if out != in {
		t.Errorf("round trip = %+v, want %+v", out, in)
	}
}

func TestParseResultBindResponse49Fixture(t *testing.T) {
	content := msgHex(t, "0a 01 31 04 00 04 13 496e76616c69642063726564656e7469616c73")
	got, err := ParseResult(content)
	if err != nil {
		t.Fatalf("ParseResult: %v", err)
	}
	if got.Code != 49 {
		t.Errorf("code = %d, want 49", got.Code)
	}
	if got.Describe() != "invalidCredentials" {
		t.Errorf("describe = %q", got.Describe())
	}
	if got.Error() != "ldap result invalidCredentials (49) Invalid credentials" {
		t.Errorf("error text = %q", got.Error())
	}
}

func TestDescribeKnownAndUnknownCodes(t *testing.T) {
	if Describe(0) != "success" || Describe(32) != "noSuchObject" || Describe(4) != "sizeLimitExceeded" {
		t.Errorf("known code names wrong")
	}
	if Describe(999) != "unknown(999)" {
		t.Errorf("unknown code name wrong")
	}
}

func TestParseResultRejectsShortPayloads(t *testing.T) {
	if _, err := ParseResult(msgHex(t, "0a 01 00")); err == nil {
		t.Errorf("want error on two fields")
	}
	if _, err := ParseResult(msgHex(t, "31 00")); err == nil {
		t.Errorf("want error on non result payload")
	}
}

func pipeConn(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

func TestSendAndReceiveRoundTrip(t *testing.T) {
	client, server := pipeConn(t)
	res, err := EncodeResult(Result{Code: 0})
	if err != nil {
		t.Fatalf("EncodeResult: %v", err)
	}
	go func() {
		payload, err := Encode(7, AppBindResponse, res)
		if err != nil {
			return
		}
		server.Write(payload)
	}()
	mc := NewConn(client, 2*time.Second)
	id, tag, content, err := mc.Receive()
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if id != 7 || tag != AppBindResponse || !bytes.Equal(content, res) {
		t.Errorf("Receive = %d %d %x", id, tag, content)
	}
	if mc.NextID() != 1 {
		t.Errorf("NextID = %d, want 1", mc.NextID())
	}
}

func TestReceiveHandlesLongFormFraming(t *testing.T) {
	client, server := pipeConn(t)
	body, err := ber.OctetString(strings.Repeat("z", 300))
	if err != nil {
		t.Fatalf("OctetString: %v", err)
	}
	payload, err := Encode(3, AppSearchResultEntry, body)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	go func() {
		for i := 0; i < len(payload); i++ {
			server.Write(payload[i : i+1])
		}
		server.Close()
	}()
	mc := NewConn(client, 2*time.Second)
	id, tag, content, err := mc.Receive()
	if err != nil {
		t.Fatalf("Receive: %v", err)
	}
	if id != 3 || tag != AppSearchResultEntry || len(content) != 304 {
		t.Errorf("Receive = %d %d len %d", id, tag, len(content))
	}
}

func TestSendIncrementsIDs(t *testing.T) {
	client, server := pipeConn(t)
	go func() {
		mc := NewConn(server, 2*time.Second)
		mc.Receive()
		mc.Receive()
	}()
	mc := NewConn(client, 2*time.Second)
	first, err := mc.Send(AppSearchRequest, ber.Null())
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	second, err := mc.Send(AppSearchRequest, ber.Null())
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if first != 1 || second != 2 {
		t.Errorf("ids = %d %d, want 1 2", first, second)
	}
}

func TestReceiveRejectsNonApplicationOp(t *testing.T) {
	client, server := pipeConn(t)
	bad, err := ber.Sequence(mustInt(5), mustApp(t))
	if err != nil {
		t.Fatalf("Sequence: %v", err)
	}
	go func() {
		server.Write(bad)
		server.Close()
	}()
	mc := NewConn(client, 2*time.Second)
	if _, _, _, err := mc.Receive(); err == nil {
		t.Errorf("want error on non application protocol op")
	}
}

func mustInt(v int64) []byte {
	b, _ := ber.Integer(v)
	return b
}

func mustApp(t *testing.T) []byte {
	t.Helper()
	b, err := ber.ContextConstructed(0, ber.Null())
	if err != nil {
		t.Fatalf("ContextConstructed: %v", err)
	}
	return b
}
