# dns-resolver

A caching DNS resolver written in Go from the wire format up, with no libraries beyond Go's own. Give it a name and it finds the address the way the internet really does it: it asks a root server, gets pointed to the servers for `.ke`, gets pointed on to the servers for the domain, and asks them.

```text
$ dnsr query -trace www.kca.ac.ke
;; www.kca.ac.ke. A @198.41.0.4 (.): NOERROR in 12ms
;; www.kca.ac.ke.: referred to the servers of ke.
;; www.kca.ac.ke. A @204.61.216.7 (ke.): NOERROR in 14ms
;; www.kca.ac.ke.: referred to the servers of kca.ac.ke.
;; www.kca.ac.ke. A @41.204.160.1 (kca.ac.ke.): NOERROR in 248ms
www.kca.ac.ke.	10800	IN	A	41.89.49.15
;; NOERROR, 1 records in 274ms
```

That is real output from [the CI run](.github/workflows/ci.yml), which looks up real names from the root servers every time the code changes.

## Try it

You need [Go 1.25](https://go.dev/dl/) or newer.

```bash
go build -o dnsr ./cmd/dnsr

./dnsr query example.com            # A records
./dnsr query gmail.com MX           # any of A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT
./dnsr query 192.0.2.1 PTR          # reverse lookup from an address
./dnsr query -trace www.kca.ac.ke   # show every step
```

Run it as a server and ask it with `dig`:

```bash
./dnsr serve -listen 127.0.0.1:5353
dig @127.0.0.1 -p 5353 example.com
```

The first answer took 65 ms in CI; the second came from the cache in 37 microseconds:

```text
msg=answered name=example.com. type=A result=NOERROR records=2 cached=false took=65.021ms
msg=answered name=example.com. type=A result=NOERROR records=2 cached=true took=37µs
```

It only works on a network that lets you send DNS queries to any server. Some offices, campuses and mobile networks redirect port 53 to their own resolver, and then `-trace` shows odd answers from the root.

## What it does

- **Follows referrals** from the 13 root servers down, starting next time from the closest zone it already knows.
- **Follows aliases** (CNAMEs), including ones that lead into another domain, and looks up a name server's own address when a referral leaves it out.
- **Caches** answers until their TTL runs out, counting the TTL down for clients. "No such name" is cached too, for as long as the zone's SOA record says (RFC 2308). When the cache is full, the least recently used answer goes.
- **UDP and TCP**, both ways round: it retries over TCP when a server's reply was cut short, and tells its own clients to do the same.
- **Shares work**: 50 clients asking for the same name at once cause one lookup.

## How it's built

```text
internal/wire       packs and parses DNS messages, with name compression
internal/cache      TTL and least-recently-used cache
internal/resolver   the lookup itself, and talking to name servers
internal/server     answers clients over UDP and TCP
cmd/dnsr            the command line
```

## Things that can go wrong, and what stops them

| Problem | What the resolver does |
|---|---|
| A packet's compression pointers loop | Each pointer must point further back than the last, so parsing always ends. |
| A server sends records for someone else's domain, to poison the cache | Records are only believed for names inside the zone that server was asked about. |
| Someone forges a reply | The query's id and source port are random, and the reply must match the id and the question. |
| Two aliases point at each other, or a zone refers back up | Ten aliases, five nested lookups and 60 queries are the limits for one name. |
| A stranger uses the server to flood someone else | Only this machine and private networks may ask, unless `-allow` says otherwise. |

It does not check DNSSEC signatures, speak DNS over TLS or HTTPS, or use IPv6 to reach name servers (it does look up AAAA records).

## Tests

```bash
go test -race ./...
go test ./internal/wire -fuzz FuzzParse -fuzztime 20s
```

The resolver tests build a small make-believe internet of root, `.ke` and `.com` servers, so they check referrals, missing glue, alias loops, dead servers and cache poisoning without touching the real one. The fuzz test feeds the parser random packets and checks that anything it accepts can be packed and parsed again unchanged. It earned its place on day one: it found that lowercasing names as Unicode text corrupted labels holding other bytes, and that input is now [kept as a test](internal/wire/testdata/fuzz/FuzzParse).

## Licence

MIT
