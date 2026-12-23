package cache

import (
	"net/netip"
	"testing"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

func a(name string, ttl uint32) wire.Record {
	return wire.Record{Name: name, Type: wire.TypeA, Class: wire.ClassIN, TTL: ttl, Addr: netip.MustParseAddr("192.0.2.1")}
}

func setup(max int) (*Cache, *time.Time) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	return New(max, time.Hour, func() time.Time { return now }), &now
}

var key = Key{"a.test.", wire.TypeA}

func TestTTLCountsDownThenExpires(t *testing.T) {
	c, now := setup(10)
	c.Put(key, Entry{Records: []wire.Record{a("a.test.", 100), a("a.test.", 60)}})
	*now = now.Add(25 * time.Second)
	e, ok := c.Get(key)
	if !ok || e.Records[0].TTL != 35 || e.Records[1].TTL != 35 {
		t.Fatalf("want both TTLs at the 35 s left for the whole answer, got %v %+v", ok, e.Records)
	}
	*now = now.Add(35 * time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("answer outlived its shortest TTL")
	}
}

func TestZeroTTLIsNotStored(t *testing.T) {
	c, _ := setup(10)
	c.Put(key, Entry{Records: []wire.Record{a("a.test.", 0)}})
	if _, ok := c.Get(key); ok {
		t.Fatal("stored an answer with TTL 0")
	}
}

func TestLongTTLIsCapped(t *testing.T) {
	c, now := setup(10)
	c.Put(key, Entry{Records: []wire.Record{a("a.test.", 7*86400)}})
	if e, _ := c.Get(key); e.Records[0].TTL != 3600 {
		t.Fatalf("TTL %d, want it capped at 3600", e.Records[0].TTL)
	}
	*now = now.Add(time.Hour)
	if _, ok := c.Get(key); ok {
		t.Fatal("kept past the cap")
	}
}

func TestNegativeAnswerUsesSOAMinimum(t *testing.T) {
	c, now := setup(10)
	soa := wire.Record{Name: "test.", Type: wire.TypeSOA, Class: 1, TTL: 900, SOA: &wire.SOA{Minimum: 30}}
	c.Put(key, Entry{RCode: wire.NXDomain, Authority: []wire.Record{soa}})
	*now = now.Add(29 * time.Second)
	if e, ok := c.Get(key); !ok || e.RCode != wire.NXDomain {
		t.Fatal("negative answer was not cached")
	}
	*now = now.Add(time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("negative answer outlived the SOA minimum")
	}
}

func TestDropsLeastRecentlyUsed(t *testing.T) {
	c, _ := setup(2)
	k := func(s string) Key { return Key{s, wire.TypeA} }
	for _, n := range []string{"one.", "two."} {
		c.Put(k(n), Entry{Records: []wire.Record{a(n, 60)}})
	}
	c.Get(k("one."))
	c.Put(k("three."), Entry{Records: []wire.Record{a("three.", 60)}})
	if _, ok := c.Get(k("two.")); ok {
		t.Fatal("two. should have been dropped")
	}
	if _, ok := c.Get(k("one.")); !ok {
		t.Fatal("one. was used more recently and should have stayed")
	}
	if s := c.Stats(); s.Evictions != 1 || s.Size != 2 || s.Hits != 2 || s.Misses != 1 {
		t.Fatalf("stats %+v", s)
	}
}
