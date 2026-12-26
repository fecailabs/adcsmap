package message

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/fecailabs/adcsmap/internal/ber"
)

const (
	AppBindRequest       byte = 0
	AppBindResponse      byte = 1
	AppUnbindRequest     byte = 2
	AppSearchRequest     byte = 3
	AppSearchResultEntry byte = 4
	AppSearchResultDone  byte = 5
)

const maxMessageBytes = 64 << 20

type Result struct {
	Code       int64
	MatchedDN  string
	Diagnostic string
}

var codeNames = map[int64]string{
	0:  "success",
	1:  "operationsError",
	2:  "protocolError",
	3:  "timeLimitExceeded",
	4:  "sizeLimitExceeded",
	7:  "authMethodNotSupported",
	8:  "strongerAuthRequired",
	10: "referral",
	11: "adminLimitExceeded",
	12: "unavailableCriticalExtension",
	16: "noSuchAttribute",
	17: "undefinedAttributeType",
	18: "inappropriateMatching",
	19: "constraintViolation",
	20: "attributeOrValueExists",
	21: "invalidAttributeSyntax",
	32: "noSuchObject",
	34: "invalidDNSyntax",
	36: "aliasProblem",
	48: "inappropriateAuthentication",
	49: "invalidCredentials",
	50: "insufficientAccessRights",
	51: "busy",
	52: "unavailable",
	53: "unwillingToPerform",
	54: "loopDetect",
	80: "other",
}

func Describe(code int64) string {
	if name, ok := codeNames[code]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", code)
}

func (r Result) Describe() string {
	return Describe(r.Code)
}

func (r Result) Error() string {
	return fmt.Sprintf("ldap result %s (%d) %s", r.Describe(), r.Code, r.Diagnostic)
}

func EncodeResult(r Result) ([]byte, error) {
	code, err := ber.Enumerated(r.Code)
	if err != nil {
		return nil, err
	}
	matched, err := ber.OctetString(r.MatchedDN)
	if err != nil {
		return nil, err
	}
	diag, err := ber.OctetString(r.Diagnostic)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(code)+len(matched)+len(diag))
	out = append(out, code...)
	out = append(out, matched...)
	out = append(out, diag...)
	return out, nil
}

func ParseResult(content []byte) (Result, error) {
	rest := content
	var r Result
	t, err := ber.Decode(rest)
	if err != nil {
		return Result{}, fmt.Errorf("ldap result: %w", err)
	}
	if t.Tag != ber.TagEnumerated {
		return Result{}, fmt.Errorf("ldap result: expected enumerated result code, got tag %d", t.Tag)
	}
	if r.Code, err = t.Int(); err != nil {
		return Result{}, fmt.Errorf("ldap result code: %w", err)
	}
	rest = rest[len(t.Bytes):]
	t, err = ber.Decode(rest)
	if err != nil {
		return Result{}, fmt.Errorf("ldap result: %w", err)
	}
	if t.Tag != ber.TagOctetString {
		return Result{}, fmt.Errorf("ldap result: expected matched dn octet string, got tag %d", t.Tag)
	}
	if r.MatchedDN, err = t.String(); err != nil {
		return Result{}, fmt.Errorf("ldap result matched dn: %w", err)
	}
	rest = rest[len(t.Bytes):]
	t, err = ber.Decode(rest)
	if err != nil {
		return Result{}, fmt.Errorf("ldap result: %w", err)
	}
	if t.Tag != ber.TagOctetString {
		return Result{}, fmt.Errorf("ldap result: expected diagnostic octet string, got tag %d", t.Tag)
	}
	if r.Diagnostic, err = t.String(); err != nil {
		return Result{}, fmt.Errorf("ldap result diagnostic: %w", err)
	}
	rest = rest[len(t.Bytes):]
	if len(rest) != 0 {
		return Result{}, fmt.Errorf("ldap result: %d trailing bytes", len(rest))
	}
	return r, nil
}

func Encode(id int64, appTag byte, opContent []byte) ([]byte, error) {
	idBytes, err := ber.Integer(id)
	if err != nil {
		return nil, err
	}
	op, err := ber.ApplicationConstructed(appTag, opContent)
	if err != nil {
		return nil, err
	}
	return ber.Sequence(idBytes, op)
}

type Conn struct {
	conn   net.Conn
	reader *bufio.Reader
	nextID int64
}

func NewConn(nc net.Conn, timeout time.Duration) *Conn {
	nc.SetDeadline(time.Now().Add(timeout))
	return &Conn{conn: nc, reader: bufio.NewReader(nc), nextID: 1}
}

func (c *Conn) NextID() int64 {
	return c.nextID
}

func (c *Conn) Send(appTag byte, opContent []byte) (int64, error) {
	id := c.nextID
	if err := c.Reply(id, appTag, opContent); err != nil {
		return 0, err
	}
	c.nextID++
	return id, nil
}

func (c *Conn) Reply(id int64, appTag byte, opContent []byte) error {
	payload, err := Encode(id, appTag, opContent)
	if err != nil {
		return err
	}
	_, err = c.conn.Write(payload)
	return err
}

func (c *Conn) Receive() (int64, byte, []byte, error) {
	b0, err := c.reader.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	b1, err := c.reader.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	headerLen := 2
	contentLen := int(b1)
	var ext []byte
	if b1 >= 0x80 {
		n := int(b1 & 0x7F)
		if n == 0 {
			return 0, 0, nil, ber.ErrIndefinite
		}
		if n > ber.MaxLongFormBytes {
			return 0, 0, nil, ber.ErrTooLarge
		}
		ext = make([]byte, n)
		if _, err := io.ReadFull(c.reader, ext); err != nil {
			return 0, 0, nil, err
		}
		headerLen = 2 + n
		contentLen = 0
		for _, x := range ext {
			contentLen = contentLen<<8 | int(x)
		}
	}
	if contentLen > maxMessageBytes {
		return 0, 0, nil, ber.ErrTooLarge
	}
	buf := make([]byte, headerLen+contentLen)
	buf[0], buf[1] = b0, b1
	if len(ext) > 0 {
		copy(buf[2:], ext)
	}
	if _, err := io.ReadFull(c.reader, buf[headerLen:]); err != nil {
		return 0, 0, nil, err
	}
	root, err := ber.Decode(buf)
	if err != nil {
		return 0, 0, nil, err
	}
	kids, err := ber.Children(root)
	if err != nil {
		return 0, 0, nil, err
	}
	if len(kids) < 2 {
		return 0, 0, nil, errors.New("ldap message: missing protocol op")
	}
	id, err := kids[0].Int()
	if err != nil {
		return 0, 0, nil, fmt.Errorf("ldap message id: %w", err)
	}
	if kids[1].Class != ber.ClassApplication {
		return 0, 0, nil, errors.New("ldap message: protocol op is not an application tag")
	}
	return id, kids[1].Tag, kids[1].Content, nil
}

func (c *Conn) Close() error {
	return c.conn.Close()
}
