package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/cache"
	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

// internet is a make-believe set of name servers, keyed by address. Each one is
// a function from question to reply.
type internet struct {
	mu      sync.Mutex
	servers map[string]func(wire.Question) *wire.Message
	log     []string
	delay   time.Duration
}

func (n *internet) Exchange(ctx context.Context, s netip.Addr, q wire.Question) (*wire.Message, error) {
	n.mu.Lock()
	n.log = append(n.log, fmt.Sprintf("%s %s %s", s, q.Name, q.Type))
	f := n.servers[s.String()]
	n.mu.Unlock()
	time.Sleep(n.delay)
	if f == nil {
		return nil, errors.New("timeout")
	}
	return f(q), nil
}

func (n *internet) count() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.log) }

func rr(line string) wire.Record {
	f := strings.Fields(line)
	r := wire.Record{Name: f[0], Class: wire.ClassIN, TTL: 300}
	r.Type, _ = wire.ParseType(f[1])
	switch r.Type {
	case wire.TypeA:
		r.Addr = netip.MustParseAddr(f[2])
	case wire.TypeSOA:
		r.SOA = &wire.SOA{MName: "ns." + f[0], RName: "admin." + f[0], Minimum: 60}
	default:
		r.Target = f[2]
	}
	return r
}

// zone builds a server for one zone from its records: it answers for names it has,
// refers to delegated child zones, and otherwise says NXDOMAIN.
func zone(name string, lines ...string) func(wire.Question) *wire.Message {
	var rs []wire.Record
	for _, l := range lines {
		rs = append(rs, rr(l))
	}
	return func(q wire.Question) *wire.Message {
		m := &wire.Message{Response: true, Questions: []wire.Question{q}}
		for _, r := range rs {
			if r.Type == wire.TypeNS && r.Name != name && wire.InZone(q.Name, r.Name) {
				m.Authority = append(m.Authority, r)
			}
		}
		if len(m.Authority) > 0 {
			for _, ns := range m.Authority {
				m.Additional = append(m.Additional, pick(rs, ns.Target, wire.TypeA)...)
			}
			return m
		}
		m.Authoritative = true
		exists := false
		for _, r := range rs {
			if r.Name == q.Name {
				exists = true
				if r.Type == q.Type || r.Type == wire.TypeCNAME {
					m.Answers = append(m.Answers, r)
				}
			}
		}
		if len(m.Answers) == 0 {
			m.Authority = []wire.Record{rr(name + " SOA")}
			if !exists {
				m.RCode = wire.NXDomain
			}
		}
		return m
	}
}

func world() *internet {
	return &internet{servers: map[string]func(wire.Question) *wire.Message{
		"10.0.0.1": zone(".", "ke. NS ns.ke.", "ns.ke. A 10.0.1.1", "com. NS ns.com.", "ns.com. A 10.0.1.2"),
		"10.0.1.1": zone("ke.", "shop.ke. NS ns1.shop.ke.", "ns1.shop.ke. A 10.0.2.1",
			"outside.ke. NS ns.host.com.",
			"evil.ke. NS ns.evil.ke.", "ns.evil.ke. A 10.0.6.6",
			"stuck.ke. NS ns.stuck.ke."),
		"10.0.1.2": zone("com.", "host.com. NS ns.host.com.", "ns.host.com. A 10.0.3.1"),
		"10.0.2.1": zone("shop.ke.", "shop.ke. A 192.0.2.10", "www.shop.ke. CNAME cdn.host.com.",
			"loop1.shop.ke. CNAME loop2.shop.ke.", "loop2.shop.ke. CNAME loop1.shop.ke."),
		"10.0.3.1": func(q wire.Question) *wire.Message {
			z := "host.com."
			if wire.InZone(q.Name, "outside.ke.") {
				z = "outside.ke."
			}
			return zone(z, "cdn.host.com. A 192.0.2.99", "ns.host.com. A 10.0.3.1", "outside.ke. A 192.0.2.50")(q)
		},
	}}
}

func newResolver(n Exchanger, roots ...string) *Resolver {
	if len(roots) == 0 {
		roots = []string{"10.0.0.1"}
	}
	var addrs []netip.Addr
	for _, r := range roots {
		addrs = append(addrs, netip.MustParseAddr(r))
	}
	return New(n, addrs, cache.New(1000, time.Hour, nil))
}

func addrsOf(a *Answer) string {
	var out []string
	for _, r := range a.Records {
		out = append(out, r.Data())
	}
	return strings.Join(out, " ")
}

func TestFollowsReferralsFromTheRoot(t *testing.T) {
	n := world()
	r := newResolver(n)
	a, err := r.Resolve(t.Context(), "Shop.KE", wire.TypeA)
	if err != nil || addrsOf(a) != "192.0.2.10" || a.Cached {
		t.Fatalf("got %+v, %v", a, err)
	}
	want := "10.0.0.1 shop.ke. A|10.0.1.1 shop.ke. A|10.0.2.1 shop.ke. A"
	if got := strings.Join(n.log, "|"); got != want {
		t.Fatalf("path %s\nwant %s", got, want)
	}
}

func TestSecondLookupUsesTheCache(t *testing.T) {
	n := world()
	r := newResolver(n)
	_, _ = r.Resolve(t.Context(), "shop.ke.", wire.TypeA)
	before := n.count()
	if a, err := r.Resolve(t.Context(), "shop.ke.", wire.TypeA); err != nil || !a.Cached || n.count() != before {
		t.Fatalf("asked the network again: %v", n.log[before:])
	}
	// A new name in the same zone goes straight to that zone's server.
	_, _ = r.Resolve(t.Context(), "www.shop.ke.", wire.TypeCNAME)
	if got := n.log[before:]; len(got) != 1 || !strings.HasPrefix(got[0], "10.0.2.1 ") {
		t.Fatalf("should have gone straight to 10.0.2.1: %v", got)
	}
}

func TestFollowsAliasIntoAnotherZone(t *testing.T) {
	a, err := newResolver(world()).Resolve(t.Context(), "www.shop.ke.", wire.TypeA)
	if err != nil || addrsOf(a) != "cdn.host.com. 192.0.2.99" {
		t.Fatalf("got %v, %v", a, err)
	}
}

func TestLooksUpServerWithoutGlue(t *testing.T) {
	a, err := newResolver(world()).Resolve(t.Context(), "outside.ke.", wire.TypeA)
	if err != nil || addrsOf(a) != "192.0.2.50" {
		t.Fatalf("got %v, %v", a, err)
	}
}

func TestNegativeAnswersAreCached(t *testing.T) {
	n := world()
	r := newResolver(n)
	a, err := r.Resolve(t.Context(), "nothing.shop.ke.", wire.TypeA)
	if err != nil || a.RCode != wire.NXDomain || len(a.Authority) != 1 {
		t.Fatalf("got %+v, %v", a, err)
	}
	a, _ = r.Resolve(t.Context(), "shop.ke.", wire.TypeMX)
	if a.RCode != wire.NoError || len(a.Records) != 0 || len(a.Authority) != 1 {
		t.Fatalf("a missing type is not NXDOMAIN: %+v", a)
	}
	before := n.count()
	_, _ = r.Resolve(t.Context(), "nothing.shop.ke.", wire.TypeA)
	_, _ = r.Resolve(t.Context(), "shop.ke.", wire.TypeMX)
	if n.count() != before {
		t.Fatal("negative answers were not cached")
	}
}

func TestAliasLoopEnds(t *testing.T) {
	if _, err := newResolver(world()).Resolve(t.Context(), "loop1.shop.ke.", wire.TypeA); !errors.Is(err, ErrCNAMELoop) {
		t.Fatalf("got %v", err)
	}
}

func TestUnreachableZoneFails(t *testing.T) {
	if _, err := newResolver(world()).Resolve(t.Context(), "stuck.ke.", wire.TypeA); !errors.Is(err, ErrNoServers) {
		t.Fatalf("got %v", err)
	}
}

func TestTriesTheNextServer(t *testing.T) {
	n := world()
	n.servers["10.0.0.8"] = func(q wire.Question) *wire.Message {
		return &wire.Message{Response: true, RCode: wire.ServFail, Questions: []wire.Question{q}}
	}
	// The first root is silent, the second is broken, the third works.
	a, err := newResolver(n, "10.0.0.9", "10.0.0.8", "10.0.0.1").Resolve(t.Context(), "shop.ke.", wire.TypeA)
	if err != nil || addrsOf(a) != "192.0.2.10" {
		t.Fatalf("got %v, %v", a, err)
	}
}

// The server for evil.ke. slips in addresses for a zone it doesn't own.
func TestIgnoresPoisonedRecords(t *testing.T) {
	n := world()
	n.servers["10.0.6.6"] = func(q wire.Question) *wire.Message {
		return &wire.Message{Response: true, Questions: []wire.Question{q},
			Answers:    []wire.Record{rr("evil.ke. A 192.0.2.66"), rr("shop.ke. A 6.6.6.6")},
			Authority:  []wire.Record{rr("shop.ke. NS ns1.shop.ke.")},
			Additional: []wire.Record{rr("ns1.shop.ke. A 6.6.6.6"), rr("shop.ke. A 6.6.6.6")},
		}
	}
	r := newResolver(n)
	if a, err := r.Resolve(t.Context(), "evil.ke.", wire.TypeA); err != nil || addrsOf(a) != "192.0.2.66" {
		t.Fatalf("got %v, %v", a, err)
	}
	if a, err := r.Resolve(t.Context(), "shop.ke.", wire.TypeA); err != nil || addrsOf(a) != "192.0.2.10" {
		t.Fatalf("poisoned: %v, %v", a, err)
	}
}

func TestSidewaysReferralIsRefused(t *testing.T) {
	n := world()
	n.servers["10.0.6.6"] = func(q wire.Question) *wire.Message {
		return &wire.Message{Response: true, Questions: []wire.Question{q}, Authority: []wire.Record{rr("ke. NS ns.ke.")}}
	}
	a, err := newResolver(n).Resolve(t.Context(), "evil.ke.", wire.TypeA)
	if err != nil || len(a.Records) != 0 || n.count() > 5 {
		t.Fatalf("got %+v, %v after %d queries", a, err, n.count())
	}
}

func TestSameLookupIsShared(t *testing.T) {
	n := world()
	n.delay = 20 * time.Millisecond
	r := newResolver(n)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if a, err := r.Resolve(t.Context(), "shop.ke.", wire.TypeA); err != nil || addrsOf(a) != "192.0.2.10" {
				t.Errorf("got %v, %v", a, err)
			}
		})
	}
	wg.Wait()
	if n.count() != 3 {
		t.Fatalf("50 callers caused %d queries, want 3", n.count())
	}
}

// A real UDP server that says "truncated", and a real TCP one with the full answer.
func TestFallsBackToTCP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Skip("TCP port in use:", err)
	}
	defer ln.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			size, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			m, _ := wire.Parse(buf[:size])
			m.Response = true
			id := m.ID
			m.ID++ // a forged reply first, which must be ignored
			b, _ := m.Pack()
			_, _ = pc.WriteTo(b, from)
			m.ID, m.Truncated = id, true
			b, _ = m.Pack()
			_, _ = pc.WriteTo(b, from)
		}
	}()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		raw, _ := ReadTCP(c)
		m, _ := wire.Parse(raw)
		m.Response = true
		for i := range 60 {
			m.Answers = append(m.Answers, rr(fmt.Sprintf("big.test. A 192.0.2.%d", i+1)))
		}
		b, _ := m.Pack()
		_ = WriteTCP(c, b)
	}()
	reply, err := Network{Port: uint16(port)}.Exchange(t.Context(), netip.MustParseAddr("127.0.0.1"), wire.Question{Name: "big.test.", Type: wire.TypeA, Class: wire.ClassIN})
	if err != nil || len(reply.Answers) != 60 {
		t.Fatalf("got %v, %v", reply, err)
	}
}
