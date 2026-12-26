package bind

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/message"
)

func decodeFixture(t *testing.T, raw []byte) (ber.TLV, error) {
	t.Helper()
	return ber.Decode(raw)
}

func bHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return b
}

func TestSimpleRequestAnonymousExactVector(t *testing.T) {
	got, err := SimpleRequest("", "")
	if err != nil {
		t.Fatalf("SimpleRequest: %v", err)
	}
	if !bytes.Equal(got, bHex(t, "02 01 03 04 00 80 00")) {
		t.Errorf("anonymous request = %s", hex.EncodeToString(got))
	}
}

func TestSimpleRequestAuthenticatedExactVector(t *testing.T) {
	got, err := SimpleRequest("CN=svc", "pw")
	if err != nil {
		t.Fatalf("SimpleRequest: %v", err)
	}
	if !bytes.Equal(got, bHex(t, "02 01 03 04 06 434e3d737663 80 02 7077")) {
		t.Errorf("authenticated request = %s", hex.EncodeToString(got))
	}
}

func TestFullBindMessageEnvelopeVector(t *testing.T) {
	body, err := SimpleRequest("", "")
	if err != nil {
		t.Fatalf("SimpleRequest: %v", err)
	}
	got, err := message.Encode(1, message.AppBindRequest, body)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(got, bHex(t, "30 0c 02 01 01 60 07 02 01 03 04 00 80 00")) {
		t.Errorf("bind envelope = %s", hex.EncodeToString(got))
	}
}

func TestBindResponse49Fixture(t *testing.T) {
	fixture := bHex(t, "61 1a 0a 01 31 04 00 04 13 496e76616c69642063726564656e7469616c73")
	root, err := decodeFixture(t, fixture)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	got, err := Response(root.Content)
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	if got.Code != 49 || got.MatchedDN != "" || got.Diagnostic != "Invalid credentials" {
		t.Errorf("parsed = %+v", got)
	}
	if got.Describe() != "invalidCredentials" {
		t.Errorf("describe = %q", got.Describe())
	}
}

func TestBindResponseSuccessFixtureWithMatchedDN(t *testing.T) {
	fixture := bHex(t, "61 17 0a 01 00 04 10 44433d636f72702c44433d6c6f63616c 04 00")
	root, err := decodeFixture(t, fixture)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	got, err := Response(root.Content)
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	if got.Code != 0 || got.MatchedDN != "DC=corp,DC=local" || got.Diagnostic != "" {
		t.Errorf("parsed = %+v", got)
	}
}

func TestUnbindExactBytes(t *testing.T) {
	if !bytes.Equal(Unbind, bHex(t, "05 00")) {
		t.Errorf("unbind body = %x", Unbind)
	}
	payload, err := message.Encode(3, message.AppUnbindRequest, Unbind)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(payload, bHex(t, "30 07 02 01 03 62 02 05 00")) {
		t.Errorf("unbind envelope = %s", hex.EncodeToString(payload))
	}
}
