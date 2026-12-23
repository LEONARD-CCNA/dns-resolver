// Command dnsr is a caching DNS resolver, and a tool that shows how a name is found.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/cache"
	"github.com/LEONARD-CCNA/dns-resolver/internal/resolver"
	"github.com/LEONARD-CCNA/dns-resolver/internal/server"
	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

const usage = `dnsr: a caching DNS resolver that starts from the root servers.

  dnsr serve [-listen 127.0.0.1:5353] [-cache 10000] [-allow 10.0.0.0/8,...] [-quiet]
  dnsr query [-trace] <name> [type]

Both also take -roots 1.2.3.4,... and -port to use other root servers, for a test network.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "dnsr:", err)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprint(errOut, usage) }
	roots := fs.String("roots", "", "root server addresses, separated by commas")
	port := fs.Uint("port", 53, "port that name servers listen on")
	size := fs.Int("cache", 10000, "most answers to keep")
	listen := fs.String("listen", "127.0.0.1:5353", "address to listen on")
	allow := fs.String("allow", "", "networks that may ask (default: this machine and private networks)")
	quiet := fs.Bool("quiet", false, "log only problems")
	trace := fs.Bool("trace", false, "show each step")
	if args[0] != "serve" && args[0] != "query" {
		fmt.Fprint(errOut, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *port == 0 || *port > 65535 {
		return fmt.Errorf("port %d is out of range", *port)
	}
	servers := resolver.RootServers
	if *roots != "" {
		servers = nil
		for _, s := range strings.Split(*roots, ",") {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				return err
			}
			servers = append(servers, a)
		}
	}
	c := cache.New(*size, 24*time.Hour, nil)
	r := resolver.New(resolver.Network{Port: uint16(*port)}, servers, c)

	if args[0] == "query" {
		if *trace {
			r.Trace = func(s string) { fmt.Fprintln(out, ";;", s) }
		}
		return query(ctx, r, fs.Args(), out)
	}
	networks := server.LocalNetworks
	if *allow != "" {
		networks = nil
		for _, s := range strings.Split(*allow, ",") {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return err
			}
			networks = append(networks, p)
		}
	}
	level := slog.LevelInfo
	if *quiet {
		level = slog.LevelWarn
	}
	log := slog.New(slog.NewTextHandler(errOut, &slog.HandlerOptions{Level: level}))
	s := &server.Server{Lookup: r, Allow: networks, Log: log}
	if err := s.Listen(*listen); err != nil {
		return err
	}
	fmt.Fprintf(out, "listening on %s (UDP and TCP)\n", s.Addr())
	s.Serve(ctx)
	st := c.Stats()
	fmt.Fprintf(out, "stopped: %d cache hits, %d misses, %d answers held\n", st.Hits, st.Misses, st.Size)
	return nil
}

func query(ctx context.Context, r *resolver.Resolver, args []string, out io.Writer) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("give a name and, if you like, a record type")
	}
	t := wire.TypeA
	if len(args) == 2 {
		var err error
		if t, err = wire.ParseType(args[1]); err != nil {
			return err
		}
	}
	name := args[0]
	if t == wire.TypePTR {
		if ip, err := netip.ParseAddr(name); err == nil {
			name = reverse(ip)
		}
	}
	started := time.Now()
	a, err := r.Resolve(ctx, name, t)
	if err != nil {
		return err
	}
	for _, rec := range a.Records {
		fmt.Fprintln(out, rec)
	}
	fmt.Fprintf(out, ";; %s, %d records in %s\n", a.RCode, len(a.Records), time.Since(started).Round(time.Millisecond))
	return nil
}

// reverse gives the name that holds an address's PTR record.
func reverse(ip netip.Addr) string {
	ip = ip.Unmap()
	b := ip.AsSlice()
	var s strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		if ip.Is4() {
			fmt.Fprintf(&s, "%d.", b[i])
		} else {
			fmt.Fprintf(&s, "%x.%x.", b[i]&0xF, b[i]>>4)
		}
	}
	if ip.Is4() {
		return s.String() + "in-addr.arpa."
	}
	return s.String() + "ip6.arpa."
}
