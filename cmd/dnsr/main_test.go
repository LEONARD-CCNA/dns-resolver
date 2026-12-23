package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func TestReverse(t *testing.T) {
	if got := reverse(netip.MustParseAddr("192.0.2.5")); got != "5.2.0.192.in-addr.arpa." {
		t.Error(got)
	}
	got := reverse(netip.MustParseAddr("2001:db8::1"))
	if !strings.HasPrefix(got, "1.0.0.0.") || !strings.HasSuffix(got, ".8.b.d.0.1.0.0.2.ip6.arpa.") || strings.Count(got, ".") != 34 {
		t.Error(got)
	}
}

func TestBadArguments(t *testing.T) {
	for _, args := range [][]string{{}, {"dance"}, {"query"}, {"query", "a.test", "BOGUS"}, {"serve", "-allow", "nonsense"}, {"query", "-port", "0", "a"}, {"query", "-roots", "x", "a"}} {
		var out bytes.Buffer
		if err := run(t.Context(), args, &out, &out); err == nil {
			t.Errorf("%q should fail", args)
		}
	}
}
