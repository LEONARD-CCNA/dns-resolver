// Package wire reads and writes DNS messages in the format RFC 1035 lays down:
// a 12-byte header, then questions, answers, authority and additional records,
// with names compressed by pointing back at earlier copies.
package wire

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Type is a record type, such as A or MX.
type Type uint16

// The record types this package knows how to decode.
const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypePTR   Type = 12
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeOPT   Type = 41
)

var typeNames = map[Type]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypePTR: "PTR",
	TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA", TypeSRV: "SRV", TypeOPT: "OPT",
}

func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

// ParseType turns "mx" or "MX" into TypeMX.
func ParseType(s string) (Type, error) {
	for t, name := range typeNames {
		if strings.EqualFold(name, s) && t != TypeOPT {
			return t, nil
		}
	}
	return 0, fmt.Errorf("unknown record type %q", s)
}

// ClassIN is the internet class, the only one in everyday use.
const ClassIN uint16 = 1

// RCode is the result code in a response header.
type RCode uint8

// Response codes used by the resolver.
const (
	NoError  RCode = 0
	FormErr  RCode = 1
	ServFail RCode = 2
	NXDomain RCode = 3
	NotImp   RCode = 4
	Refused  RCode = 5
)

func (r RCode) String() string {
	names := []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
	if int(r) < len(names) {
		return names[r]
	}
	return fmt.Sprintf("RCODE%d", uint8(r))
}

// Question asks for one type of record at one name.
type Question struct {
	Name  string
	Type  Type
	Class uint16
}

// Record is one resource record. Which fields are filled in depends on Type;
// Raw holds the data of any type the package doesn't decode.
type Record struct {
	Name  string
	Type  Type
	Class uint16
	TTL   uint32

	Addr     netip.Addr // A, AAAA
	Target   string     // NS, CNAME, PTR, MX, SRV
	Priority uint16     // MX, SRV
	Weight   uint16     // SRV
	Port     uint16     // SRV
	Text     []string   // TXT
	SOA      *SOA
	Raw      []byte
}

// SOA is the start-of-authority data of a zone.
type SOA struct {
	MName, RName                            string
	Serial, Refresh, Retry, Expire, Minimum uint32
}

// Data is the record's value in the usual zone-file style.
func (r Record) Data() string {
	switch r.Type {
	case TypeA, TypeAAAA:
		return r.Addr.String()
	case TypeNS, TypeCNAME, TypePTR:
		return r.Target
	case TypeMX:
		return fmt.Sprintf("%d %s", r.Priority, r.Target)
	case TypeSRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, r.Target)
	case TypeTXT:
		parts := make([]string, len(r.Text))
		for i, t := range r.Text {
			parts[i] = fmt.Sprintf("%q", t)
		}
		return strings.Join(parts, " ")
	case TypeSOA:
		s := r.SOA
		return fmt.Sprintf("%s %s %d %d %d %d %d", s.MName, s.RName, s.Serial, s.Refresh, s.Retry, s.Expire, s.Minimum)
	}
	return `\# ` + fmt.Sprint(len(r.Raw)) + " " + hex.EncodeToString(r.Raw)
}

func (r Record) String() string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s", r.Name, r.TTL, r.Type, r.Data())
}

// Message is a whole DNS query or response.
type Message struct {
	ID                 uint16
	Response           bool
	Opcode             uint8
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	RCode              RCode

	Questions  []Question
	Answers    []Record
	Authority  []Record
	Additional []Record
}

// Errors returned for messages that don't follow the format.
var (
	ErrShort   = errors.New("dns: message is cut short")
	ErrPointer = errors.New("dns: bad compression pointer")
	ErrName    = errors.New("dns: invalid name")
)

// Canonical lowercases a name and makes sure it ends with a dot. Only ASCII letters
// change: names are bytes, and treating them as Unicode would corrupt some.
func Canonical(name string) string {
	b := []byte(name)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	name = string(b)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// CheckName reports whether a canonical name fits DNS limits: labels of 1 to 63
// bytes and at most 255 bytes in all.
func CheckName(name string) error {
	if name == "." {
		return nil
	}
	if !strings.HasSuffix(name, ".") || len(name) > 254 {
		return ErrName
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return ErrName
		}
	}
	return nil
}

// InZone reports whether name is the zone itself or anywhere below it.
func InZone(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}

type packer struct {
	buf   []byte
	names map[string]int
}

func (p *packer) u16(v uint16) { p.buf = binary.BigEndian.AppendUint16(p.buf, v) }
func (p *packer) u32(v uint32) { p.buf = binary.BigEndian.AppendUint32(p.buf, v) }

func (p *packer) name(name string) error {
	name = Canonical(name)
	if err := CheckName(name); err != nil {
		return fmt.Errorf("%w: %q", err, name)
	}
	for name != "." {
		if at, ok := p.names[name]; ok {
			p.u16(0xC000 | uint16(at))
			return nil
		}
		if len(p.buf) < 0x4000 {
			p.names[name] = len(p.buf)
		}
		label, rest, _ := strings.Cut(name, ".")
		p.buf = append(p.buf, byte(len(label)))
		p.buf = append(p.buf, label...)
		if name = rest; name == "" {
			break
		}
	}
	p.buf = append(p.buf, 0)
	return nil
}

func (p *packer) record(r Record) error {
	if err := p.name(r.Name); err != nil {
		return err
	}
	p.u16(uint16(r.Type))
	p.u16(r.Class)
	p.u32(r.TTL)
	lenAt := len(p.buf)
	p.u16(0)
	var err error
	switch r.Type {
	case TypeA:
		if !r.Addr.Is4() {
			return fmt.Errorf("dns: A record for %s has no IPv4 address", r.Name)
		}
		p.buf = append(p.buf, r.Addr.AsSlice()...)
	case TypeAAAA:
		if !r.Addr.Is6() {
			return fmt.Errorf("dns: AAAA record for %s has no IPv6 address", r.Name)
		}
		p.buf = append(p.buf, r.Addr.AsSlice()...)
	case TypeNS, TypeCNAME, TypePTR:
		err = p.name(r.Target)
	case TypeMX:
		p.u16(r.Priority)
		err = p.name(r.Target)
	case TypeSRV:
		p.u16(r.Priority)
		p.u16(r.Weight)
		p.u16(r.Port)
		// RFC 2782 forbids compressing the target, so start from an empty table.
		saved := p.names
		p.names = map[string]int{}
		err = p.name(r.Target)
		p.names = saved
	case TypeTXT:
		for _, t := range r.Text {
			if len(t) > 255 {
				return fmt.Errorf("dns: TXT string for %s is over 255 bytes", r.Name)
			}
			p.buf = append(p.buf, byte(len(t)))
			p.buf = append(p.buf, t...)
		}
	case TypeSOA:
		if r.SOA == nil {
			return fmt.Errorf("dns: SOA record for %s has no data", r.Name)
		}
		if err = p.name(r.SOA.MName); err == nil {
			err = p.name(r.SOA.RName)
		}
		for _, v := range []uint32{r.SOA.Serial, r.SOA.Refresh, r.SOA.Retry, r.SOA.Expire, r.SOA.Minimum} {
			p.u32(v)
		}
	default:
		p.buf = append(p.buf, r.Raw...)
	}
	if err != nil {
		return err
	}
	size := len(p.buf) - lenAt - 2
	if size > 0xFFFF {
		return fmt.Errorf("dns: record for %s is too large", r.Name)
	}
	binary.BigEndian.PutUint16(p.buf[lenAt:], uint16(size))
	return nil
}

// Pack encodes the message.
func (m *Message) Pack() ([]byte, error) {
	p := &packer{buf: make([]byte, 0, 512), names: map[string]int{}}
	flags := uint16(m.Opcode&0xF)<<11 | uint16(m.RCode&0xF)
	for bit, on := range map[uint16]bool{
		1 << 15: m.Response, 1 << 10: m.Authoritative, 1 << 9: m.Truncated,
		1 << 8: m.RecursionDesired, 1 << 7: m.RecursionAvailable,
	} {
		if on {
			flags |= bit
		}
	}
	p.u16(m.ID)
	p.u16(flags)
	for _, n := range []int{len(m.Questions), len(m.Answers), len(m.Authority), len(m.Additional)} {
		if n > 0xFFFF {
			return nil, errors.New("dns: too many records")
		}
		p.u16(uint16(n))
	}
	for _, q := range m.Questions {
		if err := p.name(q.Name); err != nil {
			return nil, err
		}
		p.u16(uint16(q.Type))
		p.u16(q.Class)
	}
	for _, section := range [][]Record{m.Answers, m.Authority, m.Additional} {
		for _, r := range section {
			if err := p.record(r); err != nil {
				return nil, err
			}
		}
	}
	return p.buf, nil
}

type parser struct {
	msg []byte
	at  int
}

func (p *parser) u8() (uint8, error) {
	if p.at+1 > len(p.msg) {
		return 0, ErrShort
	}
	v := p.msg[p.at]
	p.at++
	return v, nil
}

func (p *parser) u16() (uint16, error) {
	if p.at+2 > len(p.msg) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint16(p.msg[p.at:])
	p.at += 2
	return v, nil
}

func (p *parser) u32() (uint32, error) {
	if p.at+4 > len(p.msg) {
		return 0, ErrShort
	}
	v := binary.BigEndian.Uint32(p.msg[p.at:])
	p.at += 4
	return v, nil
}

// name reads a name, following compression pointers. Each pointer must point
// further back than the last, so a loop of pointers can't hang the parser.
func (p *parser) name() (string, error) {
	var b strings.Builder
	at, limit, jumped := p.at, p.at, false
	for {
		if at >= len(p.msg) {
			return "", ErrShort
		}
		c := int(p.msg[at])
		switch {
		case c == 0:
			if !jumped {
				p.at = at + 1
			}
			if b.Len() == 0 {
				return ".", nil
			}
			return b.String(), nil
		case c&0xC0 == 0xC0:
			if at+1 >= len(p.msg) {
				return "", ErrShort
			}
			to := (c&0x3F)<<8 | int(p.msg[at+1])
			if to >= limit {
				return "", ErrPointer
			}
			if !jumped {
				p.at = at + 2
				jumped = true
			}
			at, limit = to, to
		case c&0xC0 != 0:
			return "", ErrName
		default:
			if at+1+c > len(p.msg) {
				return "", ErrShort
			}
			for _, ch := range p.msg[at+1 : at+1+c] {
				if ch == '.' { // a dot inside a label can't be told apart from a separator
					return "", ErrName
				}
				if ch >= 'A' && ch <= 'Z' {
					ch += 'a' - 'A'
				}
				b.WriteByte(ch)
			}
			b.WriteByte('.')
			if b.Len() > 254 {
				return "", ErrName
			}
			at += 1 + c
		}
	}
}

func (p *parser) record() (Record, error) {
	var r Record
	var err error
	if r.Name, err = p.name(); err != nil {
		return r, err
	}
	t, err := p.u16()
	if err != nil {
		return r, err
	}
	r.Type = Type(t)
	if r.Class, err = p.u16(); err != nil {
		return r, err
	}
	if r.TTL, err = p.u32(); err != nil {
		return r, err
	}
	size, err := p.u16()
	if err != nil {
		return r, err
	}
	end := p.at + int(size)
	if end > len(p.msg) {
		return r, ErrShort
	}
	if err := p.data(&r, end); err != nil {
		return r, err
	}
	if p.at != end {
		return r, fmt.Errorf("dns: %s record for %s has the wrong length", r.Type, r.Name)
	}
	return r, nil
}

func (p *parser) data(r *Record, end int) (err error) {
	take := func(n int) ([]byte, error) {
		if p.at+n > end {
			return nil, ErrShort
		}
		b := p.msg[p.at : p.at+n]
		p.at += n
		return b, nil
	}
	switch r.Type {
	case TypeA, TypeAAAA:
		n := 4
		if r.Type == TypeAAAA {
			n = 16
		}
		b, err := take(n)
		if err != nil {
			return err
		}
		r.Addr, _ = netip.AddrFromSlice(b)
	case TypeNS, TypeCNAME, TypePTR:
		r.Target, err = p.name()
	case TypeMX:
		if r.Priority, err = p.u16(); err == nil {
			r.Target, err = p.name()
		}
	case TypeSRV:
		for _, f := range []*uint16{&r.Priority, &r.Weight, &r.Port} {
			if *f, err = p.u16(); err != nil {
				return err
			}
		}
		r.Target, err = p.name()
	case TypeTXT:
		for p.at < end {
			n, err := p.u8()
			if err != nil {
				return err
			}
			b, err := take(int(n))
			if err != nil {
				return err
			}
			r.Text = append(r.Text, string(b))
		}
	case TypeSOA:
		s := &SOA{}
		if s.MName, err = p.name(); err != nil {
			return err
		}
		if s.RName, err = p.name(); err != nil {
			return err
		}
		for _, f := range []*uint32{&s.Serial, &s.Refresh, &s.Retry, &s.Expire, &s.Minimum} {
			if *f, err = p.u32(); err != nil {
				return err
			}
		}
		r.SOA = s
	default:
		b, err := take(end - p.at)
		if err != nil {
			return err
		}
		r.Raw = append([]byte(nil), b...)
	}
	return err
}

// Parse decodes a message. It never panics, whatever the bytes are.
func Parse(msg []byte) (*Message, error) {
	p := &parser{msg: msg}
	var head [6]uint16
	for i := range head {
		v, err := p.u16()
		if err != nil {
			return nil, err
		}
		head[i] = v
	}
	f := head[1]
	m := &Message{
		ID: head[0], Response: f&(1<<15) != 0, Opcode: uint8(f>>11) & 0xF,
		Authoritative: f&(1<<10) != 0, Truncated: f&(1<<9) != 0,
		RecursionDesired: f&(1<<8) != 0, RecursionAvailable: f&(1<<7) != 0,
		RCode: RCode(f & 0xF),
	}
	for range head[2] {
		name, err := p.name()
		if err != nil {
			return nil, err
		}
		t, err := p.u16()
		if err != nil {
			return nil, err
		}
		class, err := p.u16()
		if err != nil {
			return nil, err
		}
		m.Questions = append(m.Questions, Question{Name: name, Type: Type(t), Class: class})
	}
	for i, section := range []*[]Record{&m.Answers, &m.Authority, &m.Additional} {
		for range head[3+i] {
			r, err := p.record()
			if err != nil {
				return nil, err
			}
			*section = append(*section, r)
		}
	}
	return m, nil
}
