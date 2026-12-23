// Package cache remembers DNS answers for as long as their TTL allows, and drops
// the least recently used ones when it's full.
package cache

import (
	"container/list"
	"sync"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

// Key identifies a cached answer.
type Key struct {
	Name string
	Type wire.Type
}

// Entry is an answer: records, or a negative result (NXDOMAIN, or no records of
// this type) with the SOA that says how long to believe it.
type Entry struct {
	RCode     wire.RCode
	Records   []wire.Record
	Authority []wire.Record
}

type item struct {
	key     Key
	entry   Entry
	stored  time.Time
	expires time.Time
}

// Stats counts what the cache has done.
type Stats struct {
	Hits, Misses, Evictions uint64
	Size                    int
}

// Cache is safe for use by many goroutines.
type Cache struct {
	mu     sync.Mutex
	max    int
	maxTTL time.Duration
	now    func() time.Time
	items  map[Key]*list.Element
	order  *list.List // most recently used first
	stats  Stats
}

// New makes a cache for up to max answers. No answer is kept longer than maxTTL.
// A nil clock means time.Now.
func New(max int, maxTTL time.Duration, now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{max: max, maxTTL: maxTTL, now: now, items: map[Key]*list.Element{}, order: list.New()}
}

// Put stores an entry for the shortest TTL among its records. An answer with a
// TTL of zero is for one use only and isn't stored.
func (c *Cache) Put(k Key, e Entry) {
	ttl, any := c.maxTTL, false
	for _, rs := range [][]wire.Record{e.Records, e.Authority} {
		for _, r := range rs {
			any = true
			d := time.Duration(r.TTL) * time.Second
			if r.Type == wire.TypeSOA && r.SOA != nil && len(e.Records) == 0 {
				// RFC 2308: a negative answer lives for the lower of the two.
				d = min(d, time.Duration(r.SOA.Minimum)*time.Second)
			}
			ttl = min(ttl, d)
		}
	}
	if !any || ttl <= 0 || c.max <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	it := &item{key: k, entry: e, stored: now, expires: now.Add(ttl)}
	if el, ok := c.items[k]; ok {
		el.Value = it
		c.order.MoveToFront(el)
		return
	}
	c.items[k] = c.order.PushFront(it)
	if c.order.Len() > c.max {
		c.remove(c.order.Back())
		c.stats.Evictions++
	}
}

func (c *Cache) remove(el *list.Element) {
	delete(c.items, el.Value.(*item).key)
	c.order.Remove(el)
}

// Get returns an entry with its TTLs counted down by the time it has been stored.
func (c *Cache) Get(k Key) (Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[k]
	if !ok {
		c.stats.Misses++
		return Entry{}, false
	}
	it, now := el.Value.(*item), c.now()
	if !now.Before(it.expires) {
		c.remove(el)
		c.stats.Misses++
		return Entry{}, false
	}
	c.stats.Hits++
	c.order.MoveToFront(el)
	age := uint32(now.Sub(it.stored) / time.Second)
	left := uint32((it.expires.Sub(now) + time.Second - 1) / time.Second)
	aged := func(in []wire.Record) []wire.Record {
		out := make([]wire.Record, len(in))
		for i, r := range in {
			r.TTL = min(r.TTL-min(age, r.TTL), left)
			out[i] = r
		}
		return out
	}
	return Entry{RCode: it.entry.RCode, Records: aged(it.entry.Records), Authority: aged(it.entry.Authority)}, true
}

// Stats returns the counts so far.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Size = c.order.Len()
	return s
}
