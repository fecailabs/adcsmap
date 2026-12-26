package bind

import (
	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/message"
)

const Version = 3

func SimpleRequest(name string, password string) ([]byte, error) {
	version, err := ber.Integer(Version)
	if err != nil {
		return nil, err
	}
	dn, err := ber.OctetString(name)
	if err != nil {
		return nil, err
	}
	auth, err := ber.ContextString(0, password)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(version)+len(dn)+len(auth))
	out = append(out, version...)
	out = append(out, dn...)
	out = append(out, auth...)
	return out, nil
}

var Unbind = ber.Null()

func Response(content []byte) (message.Result, error) {
	return message.ParseResult(content)
}

func EncodeResponse(r message.Result) ([]byte, error) {
	return message.EncodeResult(r)
}
