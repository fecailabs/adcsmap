package cli

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/fecailabs/adcsmap/internal/bind"
	"github.com/fecailabs/adcsmap/internal/message"
	"github.com/fecailabs/adcsmap/internal/search"
)

type session struct {
	conn *message.Conn
}

func dial(o Options) (*session, error) {
	addr := net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(o.Timeout)*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	return &session{conn: message.NewConn(conn, time.Duration(o.Timeout)*time.Second)}, nil
}

func (s *session) close() {
	_, _ = s.conn.Send(message.AppUnbindRequest, bind.Unbind)
	_ = s.conn.Close()
}

func (s *session) bind(o Options) error {
	req, err := bind.SimpleRequest(o.BindDN, o.Password)
	if err != nil {
		return err
	}
	id, err := s.conn.Send(message.AppBindRequest, req)
	if err != nil {
		return err
	}
	for {
		msgID, tag, content, err := s.conn.Receive()
		if err != nil {
			return err
		}
		if msgID == 0 {
			continue
		}
		if msgID != id {
			return fmt.Errorf("unexpected message id %d, want %d", msgID, id)
		}
		if tag != message.AppBindResponse {
			return fmt.Errorf("unexpected message tag %d while waiting for bind response", tag)
		}
		res, err := bind.Response(content)
		if err != nil {
			return err
		}
		if res.Code != 0 {
			return res
		}
		return nil
	}
}

func (s *session) search(o Options, value string, attrs []string) ([]search.Entry, error) {
	req := search.Request{
		Base:       o.Base,
		Scope:      search.ScopeSub,
		Attr:       search.AttrObjectClass,
		Value:      value,
		Attributes: attrs,
		TimeLimit:  o.Timeout,
	}
	body, err := req.Encode()
	if err != nil {
		return nil, err
	}
	id, err := s.conn.Send(message.AppSearchRequest, body)
	if err != nil {
		return nil, err
	}
	var entries []search.Entry
	for {
		msgID, tag, content, err := s.conn.Receive()
		if err != nil {
			return nil, err
		}
		if msgID == 0 {
			continue
		}
		if msgID != id {
			return nil, fmt.Errorf("unexpected message id %d, want %d", msgID, id)
		}
		switch tag {
		case message.AppSearchResultEntry:
			entry, err := search.ParseEntry(content)
			if err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		case message.AppSearchResultDone:
			res, err := search.Done(content)
			if err != nil {
				return nil, err
			}
			if res.Code == 4 {
				return entries, nil
			}
			if res.Code != 0 {
				return nil, res
			}
			return entries, nil
		default:
			return nil, fmt.Errorf("unexpected message tag %d during search", tag)
		}
	}
}
