package search

import (
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"github.com/fecailabs/adcsmap/internal/ber"
	"github.com/fecailabs/adcsmap/internal/message"
)

const (
	ScopeBase = 0
	ScopeOne  = 1
	ScopeSub  = 2
)

const (
	AttrObjectClass    = "objectClass"
	ValueEnrollmentSvc = "pKIEnrollmentService"
	ValueTemplate      = "pKICertificateTemplate"
)

type Request struct {
	Base       string
	Scope      int
	Attr       string
	Value      string
	Attributes []string
	SizeLimit  int
	TimeLimit  int
}

func (r Request) Encode() ([]byte, error) {
	base, err := ber.OctetString(r.Base)
	if err != nil {
		return nil, err
	}
	scope, err := ber.Enumerated(int64(r.Scope))
	if err != nil {
		return nil, err
	}
	deref, err := ber.Enumerated(0)
	if err != nil {
		return nil, err
	}
	sizeLimit, err := ber.Integer(int64(r.SizeLimit))
	if err != nil {
		return nil, err
	}
	timeLimit, err := ber.Integer(int64(r.TimeLimit))
	if err != nil {
		return nil, err
	}
	typesOnly, err := ber.Boolean(false)
	if err != nil {
		return nil, err
	}
	attr, err := ber.OctetString(r.Attr)
	if err != nil {
		return nil, err
	}
	value, err := ber.OctetString(r.Value)
	if err != nil {
		return nil, err
	}
	filter, err := ber.ContextConstructed(3, attr, value)
	if err != nil {
		return nil, err
	}
	sel, err := r.encodeAttributes()
	if err != nil {
		return nil, err
	}
	parts := [][]byte{base, scope, deref, sizeLimit, timeLimit, typesOnly, filter, sel}
	out := make([]byte, 0, 128)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out, nil
}

func (r Request) encodeAttributes() ([]byte, error) {
	parts := make([][]byte, 0, len(r.Attributes))
	for _, a := range r.Attributes {
		s, err := ber.OctetString(a)
		if err != nil {
			return nil, err
		}
		parts = append(parts, s)
	}
	return ber.Sequence(parts...)
}

type Attr struct {
	Name   string
	Values [][]byte
}

func (a Attr) Text() []string {
	out := make([]string, 0, len(a.Values))
	for _, v := range a.Values {
		if utf8.Valid(v) {
			out = append(out, string(v))
			continue
		}
		out = append(out, "0x"+hex.EncodeToString(v))
	}
	return out
}

type Entry struct {
	DN    string
	Attrs []Attr
}

func (e Entry) Get(name string) [][]byte {
	for _, a := range e.Attrs {
		if equalFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

func (e Entry) GetText(name string) []string {
	values := e.Get(name)
	out := make([]string, 0, len(values))
	for _, v := range values {
		if utf8.Valid(v) {
			out = append(out, string(v))
			continue
		}
		out = append(out, "0x"+hex.EncodeToString(v))
	}
	return out
}

func (e Entry) First(name string) string {
	values := e.GetText(name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func equalFold(a string, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func ParseEntry(content []byte) (Entry, error) {
	root, err := ber.Decode(content)
	if err != nil {
		return Entry{}, fmt.Errorf("search entry: %w", err)
	}
	kids, err := ber.Children(root)
	if err != nil {
		return Entry{}, fmt.Errorf("search entry: %w", err)
	}
	if len(kids) != 2 {
		return Entry{}, fmt.Errorf("search entry: got %d fields, want 2", len(kids))
	}
	dn, err := kids[0].String()
	if err != nil {
		return Entry{}, fmt.Errorf("search entry object name: %w", err)
	}
	entry := Entry{DN: dn}
	attrs, err := ber.Children(kids[1])
	if err != nil {
		return Entry{}, fmt.Errorf("search entry attributes: %w", err)
	}
	for _, attrTLV := range attrs {
		fields, err := ber.Children(attrTLV)
		if err != nil {
			return Entry{}, fmt.Errorf("search entry attribute: %w", err)
		}
		if len(fields) != 2 {
			return Entry{}, fmt.Errorf("search entry attribute: got %d fields, want 2", len(fields))
		}
		name, err := fields[0].String()
		if err != nil {
			return Entry{}, fmt.Errorf("search entry attribute type: %w", err)
		}
		values, err := ber.Children(fields[1])
		if err != nil {
			return Entry{}, fmt.Errorf("search entry attribute values: %w", err)
		}
		attr := Attr{Name: name}
		for _, v := range values {
			attr.Values = append(attr.Values, v.Content)
		}
		entry.Attrs = append(entry.Attrs, attr)
	}
	return entry, nil
}

func EncodeEntry(e Entry) ([]byte, error) {
	dn, err := ber.OctetString(e.DN)
	if err != nil {
		return nil, err
	}
	parts := make([][]byte, 0, len(e.Attrs))
	for _, a := range e.Attrs {
		name, err := ber.OctetString(a.Name)
		if err != nil {
			return nil, err
		}
		values := make([][]byte, 0, len(a.Values))
		for _, v := range a.Values {
			raw, err := ber.Raw(v)
			if err != nil {
				return nil, err
			}
			values = append(values, raw)
		}
		set, err := ber.Set(values...)
		if err != nil {
			return nil, err
		}
		attr, err := ber.Sequence(name, set)
		if err != nil {
			return nil, err
		}
		parts = append(parts, attr)
	}
	list, err := ber.Sequence(parts...)
	if err != nil {
		return nil, err
	}
	content := make([]byte, 0, len(dn)+len(list))
	content = append(content, dn...)
	content = append(content, list...)
	return ber.ApplicationConstructed(4, content)
}

func Done(content []byte) (message.Result, error) {
	return message.ParseResult(content)
}

func EncodeDone(r message.Result) ([]byte, error) {
	return message.EncodeResult(r)
}

type CA struct {
	Name string
	Host string
	DN   string
}

func ParseCA(e Entry) CA {
	return CA{Name: e.First("cn"), Host: e.First("dnsHostName"), DN: e.DN}
}
