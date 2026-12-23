// Package server answers DNS clients over UDP and TCP.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/LEONARD-CCNA/dns-resolver/internal/resolver"
	"github.com/LEONARD-CCNA/dns-resolver/internal/wire"
)

// Lookup is the part of the resolver the server needs.
type Lookup interface {
	Resolve(ctx context.Context, name string, t wire.Type) (*resolver.Answer, error)
}

const (
	plainUDP   = 512  // the most a client accepts unless it says otherwise
	ednsUDP    = 1232 // the most this server sends over UDP, to avoid fragmented packets
	maxWorking = 1000 // UDP queries being answered at once
	maxTCP     = 200  // TCP connections open at once
	tcpIdle    = 10 * time.Second
)

// Server listens on one address over both UDP and TCP.
type Server struct {
	Lookup Lookup
	// Allow lists the networks that may ask. A resolver open to everyone gets used
	// to flood other people with replies, so anyone else is refused.
	Allow []netip.Prefix
	Log   *slog.Logger

	udp net.PacketConn
	tcp net.Listener
	wg  sync.WaitGroup
}

// LocalNetworks are loopback and the private address ranges.
var LocalNetworks = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

// Listen opens the sockets. With port 0 it picks a free one.
func (s *Server) Listen(addr string) error {
	var err error
	if s.tcp, err = net.Listen("tcp", addr); err != nil {
		return err
	}
	// Use the port TCP got, so that both are the same when it was chosen for us.
	if s.udp, err = net.ListenPacket("udp", s.tcp.Addr().String()); err != nil {
		s.tcp.Close()
		return err
	}
	return nil
}

// Addr is the address being listened on.
func (s *Server) Addr() string { return s.tcp.Addr().String() }

// Serve answers until ctx ends, then waits for the queries in hand.
func (s *Server) Serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { s.udp.Close(); s.tcp.Close() })
	defer stop()
	s.wg.Go(func() { s.serveUDP(ctx) })
	s.wg.Go(func() { s.serveTCP(ctx) })
	s.wg.Wait()
}

func (s *Server) allowed(a net.Addr) bool {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap().WithZone("")
	for _, p := range s.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) serveUDP(ctx context.Context) {
	slots := make(chan struct{}, maxWorking)
	for {
		buf := make([]byte, 4096)
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue // on Windows, an earlier reply that didn't arrive shows up here
		}
		select {
		case slots <- struct{}{}:
		default:
			continue // too busy: the client will ask again
		}
		s.wg.Go(func() {
			defer func() { <-slots }()
			if out := s.handle(ctx, buf[:n], from, true); out != nil {
				_, _ = s.udp.WriteTo(out, from)
			}
		})
	}
}

func (s *Server) serveTCP(ctx context.Context) {
	slots := make(chan struct{}, maxTCP)
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // most likely out of file handles
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		s.wg.Go(func() {
			defer func() { <-slots }()
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			for {
				_ = conn.SetDeadline(time.Now().Add(tcpIdle))
				raw, err := resolver.ReadTCP(conn)
				if err != nil {
					return
				}
				out := s.handle(ctx, raw, conn.RemoteAddr(), false)
				_ = conn.SetDeadline(time.Now().Add(tcpIdle))
				if out == nil || resolver.WriteTCP(conn, out) != nil {
					return
				}
			}
		})
	}
}

// handle turns one packet into the reply to send, or nil to stay silent.
func (s *Server) handle(ctx context.Context, raw []byte, from net.Addr, udp bool) []byte {
	q, err := wire.Parse(raw)
	if err != nil {
		if len(raw) < 12 || raw[2]&0x80 != 0 {
			return nil
		}
		m := &wire.Message{ID: uint16(raw[0])<<8 | uint16(raw[1]), Response: true, RCode: wire.FormErr}
		b, _ := m.Pack()
		return b
	}
	if q.Response {
		return nil // answering an answer could start two servers talking for ever
	}
	reply := &wire.Message{ID: q.ID, Response: true, Opcode: q.Opcode, RecursionDesired: q.RecursionDesired,
		RecursionAvailable: true, Questions: q.Questions}
	limit := plainUDP
	for _, r := range q.Additional {
		if r.Type == wire.TypeOPT { // EDNS: the class field holds the size the client accepts
			limit = min(max(int(r.Class), plainUDP), ednsUDP)
			reply.Additional = []wire.Record{{Name: ".", Type: wire.TypeOPT, Class: ednsUDP}}
			break
		}
	}
	started := time.Now()
	switch {
	case !s.allowed(from):
		reply.RCode = wire.Refused
	case q.Opcode != 0:
		reply.RCode = wire.NotImp
	case len(q.Questions) != 1:
		reply.RCode = wire.FormErr
	case q.Questions[0].Class != wire.ClassIN || q.Questions[0].Type >= 251: // no zone transfers or ANY
		reply.RCode = wire.Refused
	default:
		ans, err := s.Lookup.Resolve(ctx, q.Questions[0].Name, q.Questions[0].Type)
		if err != nil {
			reply.RCode = wire.ServFail
			s.Log.Warn("lookup failed", "name", q.Questions[0].Name, "type", q.Questions[0].Type.String(), "error", err)
		} else {
			reply.RCode, reply.Answers, reply.Authority = ans.RCode, ans.Records, ans.Authority
			s.Log.Info("answered", "name", q.Questions[0].Name, "type", q.Questions[0].Type.String(), "client", from.String(),
				"result", ans.RCode.String(), "records", len(ans.Records), "cached", ans.Cached, "took", time.Since(started).Round(time.Microsecond).String())
		}
	}
	out, err := reply.Pack()
	if !udp {
		limit = 0xFFFF
	}
	if err != nil || len(out) > limit {
		// Send an empty reply marked as truncated; the client asks again over TCP.
		reply.Truncated, reply.Answers, reply.Authority = udp, nil, nil
		if !udp {
			reply.RCode = wire.ServFail
		}
		if out, err = reply.Pack(); err != nil {
			return nil
		}
	}
	return out
}
