package resolver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

// Exchanger sends one query to one name server and returns its reply.
type Exchanger interface {
	Exchange(ctx context.Context, server netip.Addr, q wire.Question) (*wire.Message, error)
}

// Network talks to real servers: UDP first, then TCP if the reply didn't fit.
type Network struct {
	Port    uint16 // 53 if zero
	Timeout time.Duration
}

// Exchange implements Exchanger.
func (n Network) Exchange(ctx context.Context, server netip.Addr, q wire.Question) (*wire.Message, error) {
	if n.Port == 0 {
		n.Port = 53
	}
	if n.Timeout == 0 {
		n.Timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, n.Timeout)
	defer cancel()
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	query := &wire.Message{ID: binary.BigEndian.Uint16(id[:]), Questions: []wire.Question{q}}
	raw, err := query.Pack()
	if err != nil {
		return nil, err
	}
	to := netip.AddrPortFrom(server, n.Port).String()
	reply, err := overUDP(ctx, to, raw, query)
	if err == nil && reply.Truncated {
		return overTCP(ctx, to, raw, query)
	}
	return reply, err
}

// answers reports whether a reply is really for this query. An off-path attacker
// would have to guess the id, the source port and the question.
func answers(reply, query *wire.Message) bool {
	return reply.Response && reply.ID == query.ID && len(reply.Questions) == 1 && reply.Questions[0] == query.Questions[0]
}

func overUDP(ctx context.Context, to string, raw []byte, query *wire.Message) (*wire.Message, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", to)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		size, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// Keep waiting for the real reply if this one is broken or forged.
		if reply, err := wire.Parse(buf[:size]); err == nil && answers(reply, query) {
			return reply, nil
		}
	}
}

func overTCP(ctx context.Context, to string, raw []byte, query *wire.Message) (*wire.Message, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", to)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := WriteTCP(conn, raw); err != nil {
		return nil, err
	}
	b, err := ReadTCP(conn)
	if err != nil {
		return nil, err
	}
	reply, err := wire.Parse(b)
	if err != nil {
		return nil, err
	}
	if !answers(reply, query) {
		return nil, errors.New("reply doesn't match the query")
	}
	return reply, nil
}

// WriteTCP sends a message with the two-byte length that DNS over TCP puts first.
func WriteTCP(w io.Writer, msg []byte) error {
	if len(msg) > 0xFFFF {
		return errors.New("message is too long for TCP")
	}
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
	return err
}

// ReadTCP reads one length-prefixed message.
func ReadTCP(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}
