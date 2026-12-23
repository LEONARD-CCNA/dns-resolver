// Package resolver finds answers the way a full resolver does: it starts at the
// root servers and follows referrals down to the servers that own the name.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/cache"
	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

// RootServers are the IPv4 addresses of a.root-servers.net to m.root-servers.net.
var RootServers = func() []netip.Addr {
	var out []netip.Addr
	for _, s := range []string{
		"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241", "192.112.36.4",
		"198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42", "202.12.27.33",
	} {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}()

// Limits that keep a badly set up or hostile zone from running the resolver forever.
const (
	maxQueries = 60 // to name servers, for one lookup and everything it needs
	maxCNAMEs  = 10
	maxDepth   = 5 // looking up a name server's address while looking up a name
)

// Errors that end a lookup.
var (
	ErrTooMuchWork = errors.New("gave up: too many queries for one name")
	ErrCNAMELoop   = errors.New("gave up: too many aliases in a row")
	ErrNoServers   = errors.New("no name server gave a usable answer")
)

// Answer is the result of a lookup.
type Answer struct {
	RCode     wire.RCode
	Records   []wire.Record // CNAMEs in order, then the records asked for
	Authority []wire.Record // the SOA, for a negative answer
	Cached    bool          // no name server had to be asked
}

// Resolver looks names up. Use New.
type Resolver struct {
	net   Exchanger
	roots []netip.Addr
	cache *cache.Cache

	// Trace, if set, is told about each step.
	Trace func(string)

	mu       sync.Mutex
	inflight map[cache.Key]*call
}

type call struct {
	done chan struct{}
	ans  *Answer
	err  error
}

// New makes a resolver that starts from the given root servers.
func New(x Exchanger, roots []netip.Addr, c *cache.Cache) *Resolver {
	return &Resolver{net: x, roots: roots, cache: c, inflight: map[cache.Key]*call{}}
}

type lookup struct {
	*Resolver
	queries int
	asked   bool
}

func (l *lookup) trace(format string, args ...any) {
	if l.Trace != nil {
		l.Trace(fmt.Sprintf(format, args...))
	}
}

// Resolve finds records of type t at name. Callers asking the same thing at the
// same moment share one lookup.
func (r *Resolver) Resolve(ctx context.Context, name string, t wire.Type) (*Answer, error) {
	name = wire.Canonical(name)
	if err := wire.CheckName(name); err != nil {
		return nil, err
	}
	k := cache.Key{Name: name, Type: t}
	r.mu.Lock()
	if c, ok := r.inflight[k]; ok {
		r.mu.Unlock()
		select {
		case <-c.done:
			return c.ans, c.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c := &call{done: make(chan struct{})}
	r.inflight[k] = c
	r.mu.Unlock()

	// The lookup is shared, so one caller hanging up must not end it for the rest.
	shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	go func() {
		defer cancel()
		l := &lookup{Resolver: r}
		c.ans, c.err = l.resolve(shared, name, t, 0)
		if c.ans != nil {
			c.ans.Cached = !l.asked
		}
		r.mu.Lock()
		delete(r.inflight, k)
		r.mu.Unlock()
		close(c.done)
	}()
	select {
	case <-c.done:
		return c.ans, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// resolve follows aliases until it reaches the records asked for.
func (l *lookup) resolve(ctx context.Context, name string, t wire.Type, depth int) (*Answer, error) {
	out := &Answer{}
	for range maxCNAMEs + 1 {
		e, err := l.one(ctx, name, t, depth)
		if err != nil {
			return nil, err
		}
		out.RCode = e.RCode
		out.Records = append(out.Records, e.Records...)
		out.Authority = e.Authority
		if len(e.Records) != 1 || e.Records[0].Type != wire.TypeCNAME || t == wire.TypeCNAME {
			return out, nil
		}
		l.trace("%s is an alias for %s", name, e.Records[0].Target)
		name = e.Records[0].Target
	}
	return nil, ErrCNAMELoop
}

// one answers for exactly one name: its records, its CNAME, or a negative answer.
func (l *lookup) one(ctx context.Context, name string, t wire.Type, depth int) (cache.Entry, error) {
	for _, k := range []cache.Key{{Name: name, Type: t}, {Name: name, Type: wire.TypeCNAME}} {
		if e, ok := l.cache.Get(k); ok && (k.Type == t || len(e.Records) > 0) {
			l.trace("%s %s: from the cache", name, k.Type)
			return e, nil
		}
	}
	zone, servers := l.closest(name)
	for {
		reply, err := l.ask(ctx, zone, servers, wire.Question{Name: name, Type: t, Class: wire.ClassIN})
		if err != nil {
			return cache.Entry{}, err
		}
		if reply.RCode == wire.NXDomain {
			e := cache.Entry{RCode: wire.NXDomain, Authority: soaOf(reply, zone)}
			l.cache.Put(cache.Key{Name: name, Type: t}, e)
			return e, nil
		}
		for _, want := range []wire.Type{t, wire.TypeCNAME} {
			if rs := pick(reply.Answers, name, want); len(rs) > 0 {
				if want == wire.TypeCNAME {
					rs = rs[:1]
				}
				e := cache.Entry{Records: rs}
				l.cache.Put(cache.Key{Name: name, Type: want}, e)
				return e, nil
			}
		}
		child, ns := referral(reply, name, zone)
		if child == "" {
			e := cache.Entry{Authority: soaOf(reply, zone)} // the name exists but has no such record
			l.cache.Put(cache.Key{Name: name, Type: t}, e)
			return e, nil
		}
		l.cache.Put(cache.Key{Name: child, Type: wire.TypeNS}, cache.Entry{Records: ns})
		l.keepGlue(reply, ns, zone)
		next := l.addresses(ctx, ns, depth)
		if len(next) == 0 {
			return cache.Entry{}, fmt.Errorf("%w: can't find an address for any server of %s", ErrNoServers, child)
		}
		l.trace("%s: referred to the servers of %s", name, child)
		zone, servers = child, next
	}
}

// closest finds the deepest zone above name whose servers are already known.
func (l *lookup) closest(name string) (string, []netip.Addr) {
	for zone := name; zone != "."; zone = parent(zone) {
		if e, ok := l.cache.Get(cache.Key{Name: zone, Type: wire.TypeNS}); ok {
			if addrs := l.cachedAddresses(e.Records); len(addrs) > 0 {
				return zone, addrs
			}
		}
	}
	return ".", l.roots
}

func parent(name string) string {
	for i := range name {
		if name[i] == '.' && i+1 < len(name) {
			return name[i+1:]
		}
	}
	return "."
}

func (l *lookup) cachedAddresses(ns []wire.Record) []netip.Addr {
	var out []netip.Addr
	for _, r := range ns {
		if e, ok := l.cache.Get(cache.Key{Name: r.Target, Type: wire.TypeA}); ok {
			for _, a := range e.Records {
				if a.Type == wire.TypeA {
					out = append(out, a.Addr)
				}
			}
		}
	}
	return out
}

// addresses returns IPv4 addresses for a zone's servers, looking them up only if
// the referral didn't include any.
func (l *lookup) addresses(ctx context.Context, ns []wire.Record, depth int) []netip.Addr {
	if out := l.cachedAddresses(ns); len(out) > 0 {
		return out
	}
	if depth >= maxDepth {
		return nil
	}
	for _, r := range ns {
		if wire.InZone(r.Target, r.Name) {
			continue // only the zone itself could say, and it can't be reached without this
		}
		ans, err := l.resolve(ctx, r.Target, wire.TypeA, depth+1)
		if err != nil {
			continue
		}
		var out []netip.Addr
		for _, a := range ans.Records {
			if a.Type == wire.TypeA {
				out = append(out, a.Addr)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// keepGlue stores addresses that came along with a referral. A server is only
// believed about names in the zone it was asked for; otherwise the owner of one
// domain could plant false addresses for another.
func (l *lookup) keepGlue(reply *wire.Message, ns []wire.Record, zone string) {
	for _, n := range ns {
		if !wire.InZone(n.Target, zone) {
			continue
		}
		if rs := pick(reply.Additional, n.Target, wire.TypeA); len(rs) > 0 {
			l.cache.Put(cache.Key{Name: n.Target, Type: wire.TypeA}, cache.Entry{Records: rs})
		}
	}
}

// ask tries each server in turn until one gives a usable reply.
func (l *lookup) ask(ctx context.Context, zone string, servers []netip.Addr, q wire.Question) (*wire.Message, error) {
	var last error
	for _, s := range servers {
		if l.queries++; l.queries > maxQueries {
			return nil, ErrTooMuchWork
		}
		l.asked = true
		started := time.Now()
		reply, err := l.net.Exchange(ctx, s, q)
		took := time.Since(started).Round(time.Millisecond)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		switch {
		case err != nil:
			last = err
			l.trace("%s %s @%s (%s): %v", q.Name, q.Type, s, zone, err)
		case reply.RCode != wire.NoError && reply.RCode != wire.NXDomain:
			last = fmt.Errorf("%s answered %s", s, reply.RCode)
			l.trace("%s %s @%s (%s): %s", q.Name, q.Type, s, zone, reply.RCode)
		default:
			l.trace("%s %s @%s (%s): %s in %s", q.Name, q.Type, s, zone, reply.RCode, took)
			return reply, nil
		}
	}
	return nil, fmt.Errorf("%w: %s: %v", ErrNoServers, zone, last)
}

func pick(rs []wire.Record, name string, t wire.Type) []wire.Record {
	var out []wire.Record
	for _, r := range rs {
		if r.Name == name && r.Type == t && r.Class == wire.ClassIN {
			out = append(out, r)
		}
	}
	return out
}

func soaOf(reply *wire.Message, zone string) []wire.Record {
	for _, r := range reply.Authority {
		if r.Type == wire.TypeSOA && wire.InZone(r.Name, zone) {
			return []wire.Record{r}
		}
	}
	return nil
}

// referral picks out the delegation in a reply. It must lead downwards, to a zone
// below the current one that holds the name, so a lookup always makes progress.
func referral(reply *wire.Message, name, zone string) (string, []wire.Record) {
	byZone := map[string][]wire.Record{}
	for _, r := range reply.Authority {
		if r.Type == wire.TypeNS && r.Name != zone && wire.InZone(r.Name, zone) && wire.InZone(name, r.Name) {
			byZone[r.Name] = append(byZone[r.Name], r)
		}
	}
	if len(byZone) == 0 {
		return "", nil
	}
	zones := make([]string, 0, len(byZone))
	for z := range byZone {
		zones = append(zones, z)
	}
	sort.Slice(zones, func(i, j int) bool { return len(zones[i]) > len(zones[j]) })
	return zones[0], byZone[zones[0]]
}
