package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/resolver"
	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

type fake struct{}

func (fake) Resolve(_ context.Context, name string, _ wire.Type) (*resolver.Answer, error) {
	a := func(n int) wire.Record {
		return wire.Record{Name: name, Type: wire.TypeA, Class: wire.ClassIN, TTL: 60, Addr: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", n))}
	}
	switch name {
	case "one.test.":
		return &resolver.Answer{Records: []wire.Record{a(1)}}, nil
	case "big.test.":
		out := &resolver.Answer{}
		for i := range 200 {
			out.Records = append(out.Records, a(i))
		}
		return out, nil
	case "none.test.":
		return &resolver.Answer{RCode: wire.NXDomain}, nil
	}
	return nil, errors.New("broken")
}

func start(t *testing.T, allow []netip.Prefix) string {
	s := &Server{Lookup: fake{}, Allow: allow, Log: slog.New(slog.DiscardHandler)}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	return s.Addr()
}

func ask(t *testing.T, network, addr string, m *wire.Message) *wire.Message {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var in []byte
	if network == "tcp" {
		if err := resolver.WriteTCP(c, raw); err != nil {
			t.Fatal(err)
		}
		in, err = resolver.ReadTCP(c)
	} else {
		_, _ = c.Write(raw)
		in = make([]byte, 4096)
		var n int
		n, err = c.Read(in)
		in = in[:n]
	}
	if err != nil {
		t.Fatal(err)
	}
	out, err := wire.Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	if out.ID != m.ID || !out.Response {
		t.Fatalf("reply doesn't belong to the query: %+v", out)
	}
	return out
}

func query(name string) *wire.Message {
	return &wire.Message{ID: 77, RecursionDesired: true, Questions: []wire.Question{{Name: name, Type: wire.TypeA, Class: wire.ClassIN}}}
}

func TestAnswers(t *testing.T) {
	addr := start(t, LocalNetworks)
	for _, network := range []string{"udp", "tcp"} {
		if m := ask(t, network, addr, query("one.test.")); m.RCode != 0 || len(m.Answers) != 1 || !m.RecursionAvailable {
			t.Errorf("%s: %+v", network, m)
		}
		if m := ask(t, network, addr, query("none.test.")); m.RCode != wire.NXDomain {
			t.Errorf("%s: got %s, want NXDOMAIN", network, m.RCode)
		}
		if m := ask(t, network, addr, query("broken.test.")); m.RCode != wire.ServFail {
			t.Errorf("%s: got %s, want SERVFAIL", network, m.RCode)
		}
	}
}

func TestBigAnswerIsTruncatedOverUDPOnly(t *testing.T) {
	addr := start(t, LocalNetworks)
	if m := ask(t, "udp", addr, query("big.test.")); !m.Truncated || len(m.Answers) != 0 {
		t.Errorf("UDP: truncated=%v with %d answers", m.Truncated, len(m.Answers))
	}
	if m := ask(t, "tcp", addr, query("big.test.")); m.Truncated || len(m.Answers) != 200 {
		t.Errorf("TCP: truncated=%v with %d answers", m.Truncated, len(m.Answers))
	}
}

func TestEDNSIsAcknowledged(t *testing.T) {
	q := query("one.test.")
	q.Additional = []wire.Record{{Name: ".", Type: wire.TypeOPT, Class: 4096}}
	if m := ask(t, "udp", start(t, LocalNetworks), q); len(m.Additional) != 1 || m.Additional[0].Class != ednsUDP {
		t.Fatalf("%+v", m.Additional)
	}
}

func TestStrangersAreRefused(t *testing.T) {
	addr := start(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	if m := ask(t, "udp", addr, query("one.test.")); m.RCode != wire.Refused || len(m.Answers) != 0 {
		t.Fatalf("got %s with %d answers", m.RCode, len(m.Answers))
	}
}

func TestOddQueries(t *testing.T) {
	addr := start(t, LocalNetworks)
	q := query("one.test.")
	q.Opcode = 5
	if m := ask(t, "udp", addr, q); m.RCode != wire.NotImp {
		t.Errorf("dynamic update: got %s", m.RCode)
	}
	q = query("one.test.")
	q.Questions[0].Type = 252 // AXFR
	if m := ask(t, "tcp", addr, q); m.RCode != wire.Refused {
		t.Errorf("zone transfer: got %s", m.RCode)
	}
	if m := ask(t, "udp", addr, &wire.Message{ID: 1}); m.RCode != wire.FormErr {
		t.Errorf("no question: got %s", m.RCode)
	}
}
