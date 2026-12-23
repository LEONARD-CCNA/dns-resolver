package wire

import (
	"bytes"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func sample() *Message {
	return &Message{
		ID: 0xBEEF, Response: true, RecursionDesired: true, RecursionAvailable: true, Authoritative: true,
		Questions: []Question{{"www.example.co.ke.", TypeA, ClassIN}},
		Answers: []Record{
			{Name: "www.example.co.ke.", Type: TypeCNAME, Class: ClassIN, TTL: 300, Target: "web.example.co.ke."},
			{Name: "web.example.co.ke.", Type: TypeA, Class: ClassIN, TTL: 60, Addr: netip.MustParseAddr("192.0.2.7")},
			{Name: "web.example.co.ke.", Type: TypeAAAA, Class: ClassIN, TTL: 60, Addr: netip.MustParseAddr("2001:db8::7")},
			{Name: "example.co.ke.", Type: TypeMX, Class: ClassIN, TTL: 60, Priority: 10, Target: "mail.example.co.ke."},
			{Name: "example.co.ke.", Type: TypeTXT, Class: ClassIN, TTL: 60, Text: []string{"v=spf1 -all", "second"}},
			{Name: "_sip._tcp.example.co.ke.", Type: TypeSRV, Class: ClassIN, TTL: 60, Priority: 1, Weight: 2, Port: 5060, Target: "sip.example.co.ke."},
		},
		Authority: []Record{{Name: "example.co.ke.", Type: TypeSOA, Class: ClassIN, TTL: 900,
			SOA: &SOA{"ns1.example.co.ke.", "admin.example.co.ke.", 2026122301, 7200, 900, 1209600, 300}}},
		Additional: []Record{{Name: "x.example.co.ke.", Type: Type(999), Class: ClassIN, TTL: 1, Raw: []byte{1, 2, 3}}},
	}
}

func TestRoundTrip(t *testing.T) {
	want := sample()
	b, err := want.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestNamesAreCompressed(t *testing.T) {
	b, err := sample().Pack()
	if err != nil {
		t.Fatal(err)
	}
	// "example" is spelled out once, plus once in the SRV target, which must not be compressed.
	if n := bytes.Count(b, []byte("\x07example")); n != 2 {
		t.Fatalf("example appears %d times, want 2", n)
	}
}

// A real query for example.com A, as sent by dig with id 0x1234.
func TestParsesKnownBytes(t *testing.T) {
	raw := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07EXAMPLE\x03com\x00\x00\x01\x00\x01")
	m, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 0x1234 || !m.RecursionDesired || m.Response || m.Questions[0] != (Question{"example.com.", TypeA, ClassIN}) {
		t.Fatalf("parsed wrongly: %+v", m)
	}
}

func TestRejectsBadInput(t *testing.T) {
	head := "\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
	cases := map[string]struct {
		raw  string
		want error
	}{
		"empty":               {"", ErrShort},
		"header only":         {head, ErrShort},
		"pointer to itself":   {head + "\xC0\x0C\x00\x01\x00\x01", ErrPointer},
		"pointer forwards":    {head + "\xC0\x20\x00\x01\x00\x01", ErrPointer},
		"label past the end":  {head + "\x3Fabc", ErrShort},
		"reserved label type": {head + "\x80\x00\x00\x01\x00\x01", ErrName},
		"dot inside a label":  {head + "\x03a.b\x00\x00\x01\x00\x01", ErrName},
	}
	for name, c := range cases {
		if _, err := Parse([]byte(c.raw)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestPackRejectsLongNames(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 64) + ".com.", strings.Repeat("abcdefg.", 40), "a..b."} {
		m := &Message{Questions: []Question{{name, TypeA, ClassIN}}}
		if _, err := m.Pack(); !errors.Is(err, ErrName) {
			t.Errorf("%.20s…: got %v, want ErrName", name, err)
		}
	}
}

func TestInZone(t *testing.T) {
	for _, c := range []struct {
		name, zone string
		want       bool
	}{
		{"www.example.com.", "example.com.", true}, {"example.com.", "example.com.", true},
		{"badexample.com.", "example.com.", false}, {"anything.", ".", true}, {"com.", "example.com.", false},
	} {
		if InZone(c.name, c.zone) != c.want {
			t.Errorf("InZone(%q, %q) should be %v", c.name, c.zone, c.want)
		}
	}
}

// Anything that parses must pack again and mean the same thing.
func FuzzParse(f *testing.F) {
	b, _ := sample().Pack()
	f.Add(b)
	f.Add([]byte("\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\xC0\x0C\x00\x01\x00\x01"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		b, err := m.Pack()
		if err != nil {
			t.Fatalf("parsed but can't pack: %v", err)
		}
		again, err := Parse(b)
		if err != nil {
			t.Fatalf("packed but can't parse: %v", err)
		}
		if !reflect.DeepEqual(m, again) {
			t.Fatalf("changed:\n%+v\n%+v", m, again)
		}
	})
}
