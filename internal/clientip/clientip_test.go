package clientip

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

type hdr struct{ k, v string }

func req(remote string, hs ...hdr) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for _, h := range hs {
		r.Header.Add(h.k, h.v)
	}
	return r
}

func TestResolve(t *testing.T) {
	trusted := []string{"10.0.0.0/8", "fd00::/8"}
	cf := "CF-Connecting-IP"
	many := func(n int, e string) string { return strings.TrimSuffix(strings.Repeat(e+",", n), ",") }

	tests := []struct {
		name      string
		trusted   []string
		header    string
		remote    string
		hs        []hdr
		want      string // "" means invalid
		wantProxy bool
		wantPeer  string
	}{
		{"untrusted v4 ignores spoofed CF", trusted, cf, "203.0.113.9:1234", []hdr{{cf, "1.2.3.4"}}, "203.0.113.9", false, "203.0.113.9"},
		{"untrusted v4 ignores spoofed XFF", trusted, cf, "203.0.113.9:1234", []hdr{{xff, "1.2.3.4"}}, "203.0.113.9", false, "203.0.113.9"},
		{"untrusted v6 ignores spoofed CF", trusted, cf, "[2001:db8::9]:1234", []hdr{{cf, "1.2.3.4"}}, "2001:db8::9", false, "2001:db8::9"},
		{"untrusted v6 ignores spoofed XFF", trusted, cf, "[2001:db8::9]:1234", []hdr{{xff, "1.2.3.4"}}, "2001:db8::9", false, "2001:db8::9"},
		{"no trusted proxies ignores headers", nil, cf, "10.0.0.1:1", []hdr{{cf, "1.2.3.4"}}, "10.0.0.1", false, "10.0.0.1"},

		{"trusted CF", trusted, cf, "10.0.0.1:1", []hdr{{cf, "1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},
		{"trusted CF v6", trusted, cf, "[fd00::1]:1", []hdr{{cf, " 2001:db8::5 "}}, "2001:db8::5", true, "fd00::1"},
		{"custom header", trusted, "X-Real-IP", "10.0.0.1:1", []hdr{{"X-Real-IP", "1.2.3.4"}, {cf, "9.9.9.9"}}, "1.2.3.4", true, "10.0.0.1"},
		{"empty header config uses XFF only", trusted, "", "10.0.0.1:1", []hdr{{cf, "9.9.9.9"}, {xff, "1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},
		{"CF mapped v4 unmapped", trusted, cf, "10.0.0.1:1", []hdr{{cf, "::ffff:1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},

		{"xff rightmost", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.1.1.1, 2.2.2.2"}}, "2.2.2.2", true, "10.0.0.1"},
		{"xff skips trusted right", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.1.1.1, 2.2.2.2, 10.0.0.7, 10.0.0.8"}}, "2.2.2.2", true, "10.0.0.1"},
		{"xff attacker prepended ignored", trusted, cf, "10.0.0.1:1", []hdr{{xff, "6.6.6.6, 1.1.1.1, 10.0.0.7"}}, "1.1.1.1", true, "10.0.0.1"},
		{"xff multiple lines combined", trusted, cf, "10.0.0.1:1", []hdr{{xff, "6.6.6.6"}, {xff, "1.1.1.1, 10.0.0.7"}, {xff, "10.0.0.9"}}, "1.1.1.1", true, "10.0.0.1"},
		{"xff multiple lines rightmost line wins", trusted, cf, "10.0.0.1:1", []hdr{{xff, "6.6.6.6"}, {xff, "2.2.2.2"}}, "2.2.2.2", true, "10.0.0.1"},
		{"xff all trusted leftmost", trusted, cf, "10.0.0.1:1", []hdr{{xff, "10.0.0.5, 10.0.0.6, 10.0.0.7"}}, "10.0.0.5", true, "10.0.0.1"},
		{"xff ipv4 port", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.2.3.4:5555"}}, "1.2.3.4", true, "10.0.0.1"},
		{"xff v6 port", trusted, cf, "10.0.0.1:1", []hdr{{xff, "[2001:db8::1]:443"}}, "2001:db8::1", true, "10.0.0.1"},
		{"xff bare v6", trusted, cf, "10.0.0.1:1", []hdr{{xff, "2001:db8::1"}}, "2001:db8::1", true, "10.0.0.1"},
		{"xff mapped unmapped", trusted, cf, "10.0.0.1:1", []hdr{{xff, "::ffff:1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},
		{"xff mapped trusted entry skipped", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.1.1.1, ::ffff:10.0.0.3"}}, "1.1.1.1", true, "10.0.0.1"},
		{"xff absent -> peer", trusted, cf, "10.0.0.1:1", nil, "10.0.0.1", true, "10.0.0.1"},

		{"CF garbage -> xff", trusted, cf, "10.0.0.1:1", []hdr{{cf, "nope"}, {xff, "1.1.1.1"}}, "1.1.1.1", true, "10.0.0.1"},
		{"CF empty -> peer", trusted, cf, "10.0.0.1:1", []hdr{{cf, ""}}, "10.0.0.1", true, "10.0.0.1"},
		{"CF list -> xff", trusted, cf, "10.0.0.1:1", []hdr{{cf, "1.1.1.1, 2.2.2.2"}, {xff, "3.3.3.3"}}, "3.3.3.3", true, "10.0.0.1"},
		{"CF repeated -> xff", trusted, cf, "10.0.0.1:1", []hdr{{cf, "1.1.1.1"}, {cf, "2.2.2.2"}, {xff, "3.3.3.3"}}, "3.3.3.3", true, "10.0.0.1"},
		{"CF repeated no xff -> peer", trusted, cf, "10.0.0.1:1", []hdr{{cf, "1.1.1.1"}, {cf, "2.2.2.2"}}, "10.0.0.1", true, "10.0.0.1"},
		{"CF with port -> xff", trusted, cf, "10.0.0.1:1", []hdr{{cf, "1.1.1.1:80"}, {xff, "3.3.3.3"}}, "3.3.3.3", true, "10.0.0.1"},
		{"CF with zone -> peer", trusted, cf, "10.0.0.1:1", []hdr{{cf, "fe80::1%eth0"}}, "10.0.0.1", true, "10.0.0.1"},
		{"CF bracketed -> peer", trusted, cf, "10.0.0.1:1", []hdr{{cf, "[2001:db8::1]"}}, "10.0.0.1", true, "10.0.0.1"},

		{"xff garbage -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, "garbage"}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff empty entries -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, ",,"}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff empty value -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, ""}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff zone -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, "fe80::1%eth0"}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff malformed right of valid -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.1.1.1, bogus"}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff malformed left of untrusted ok", trusted, cf, "10.0.0.1:1", []hdr{{xff, "bogus, 1.1.1.1"}}, "1.1.1.1", true, "10.0.0.1"},
		{"xff 33 trusted -> peer", trusted, cf, "10.0.0.1:1", []hdr{{xff, many(33, "10.0.0.2")}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff 32 trusted -> leftmost", trusted, cf, "10.0.0.1:1", []hdr{{xff, "10.0.0.9," + many(31, "10.0.0.2")}}, "10.0.0.9", true, "10.0.0.1"},
		{"xff untrusted beyond cap not reached", trusted, cf, "10.0.0.1:1", []hdr{{xff, "1.1.1.1," + many(32, "10.0.0.2")}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff very long no panic", trusted, cf, "10.0.0.1:1", []hdr{{xff, strings.Repeat("a", 1<<20)}}, "10.0.0.1", true, "10.0.0.1"},
		{"xff very many commas no panic", trusted, cf, "10.0.0.1:1", []hdr{{xff, strings.Repeat(",", 1<<16)}}, "10.0.0.1", true, "10.0.0.1"},

		{"mapped peer matches v4 CIDR", trusted, cf, "[::ffff:10.0.0.1]:1", []hdr{{cf, "1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},
		{"mapped untrusted peer unmapped", trusted, cf, "[::ffff:203.0.113.9]:1", []hdr{{cf, "1.2.3.4"}}, "203.0.113.9", false, "203.0.113.9"},
		{"peer without port", trusted, cf, "10.0.0.1", []hdr{{cf, "1.2.3.4"}}, "1.2.3.4", true, "10.0.0.1"},
		{"peer with zone stripped", trusted, cf, "[fe80::1%eth0]:1", nil, "fe80::1", false, "fe80::1"},

		{"unparseable remote", trusted, cf, "not-an-addr", []hdr{{cf, "1.2.3.4"}, {xff, "5.5.5.5"}}, "", false, ""},
		{"empty remote", trusted, cf, "", []hdr{{cf, "1.2.3.4"}}, "", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := New(tt.trusted, tt.header)
			if err != nil {
				t.Fatal(err)
			}
			got := r.Resolve(req(tt.remote, tt.hs...))
			check := func(label string, a netip.Addr, want string) {
				t.Helper()
				if want == "" {
					if a.IsValid() {
						t.Errorf("%s = %v, want invalid", label, a)
					}
					return
				}
				if a != netip.MustParseAddr(want) {
					t.Errorf("%s = %v, want %s", label, a, want)
				}
			}
			check("Client", got.Client, tt.want)
			check("Peer", got.Peer, tt.wantPeer)
			if got.ViaProxy != tt.wantProxy {
				t.Errorf("ViaProxy = %v, want %v", got.ViaProxy, tt.wantProxy)
			}
		})
	}
}

func TestNilResolverIsSafe(t *testing.T) {
	var r *Resolver
	got := r.Resolve(req("10.0.0.1:1", hdr{"CF-Connecting-IP", "1.2.3.4"}, hdr{xff, "1.2.3.4"}))
	if got.Client != netip.MustParseAddr("10.0.0.1") || got.ViaProxy {
		t.Errorf("nil resolver = %+v, want bare peer", got)
	}
	h := r.Wrap(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		if From(rq).ViaProxy {
			t.Error("nil resolver Wrap marked ViaProxy")
		}
	}))
	h.ServeHTTP(httptest.NewRecorder(), req("10.0.0.1:1"))
}

func TestWrapAndFrom(t *testing.T) {
	r, err := New([]string{"10.0.0.0/8"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	var got Info
	h := r.Wrap(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) { got = From(rq) }))
	h.ServeHTTP(httptest.NewRecorder(), req("10.0.0.1:1", hdr{"CF-Connecting-IP", "1.2.3.4"}))
	if got.Client != netip.MustParseAddr("1.2.3.4") || got.Peer != netip.MustParseAddr("10.0.0.1") || !got.ViaProxy {
		t.Errorf("From after Wrap = %+v", got)
	}
	if got.ClientString() != "1.2.3.4" {
		t.Errorf("ClientString = %q", got.ClientString())
	}
}

func TestFromWithoutWrapIgnoresHeaders(t *testing.T) {
	got := From(req("10.0.0.1:1", hdr{"CF-Connecting-IP", "1.2.3.4"}, hdr{xff, "5.5.5.5"}))
	if got.Client != netip.MustParseAddr("10.0.0.1") || got.ViaProxy {
		t.Errorf("From without Wrap = %+v, want bare peer", got)
	}
	bad := From(req("garbage", hdr{xff, "5.5.5.5"}))
	if bad.Client.IsValid() || bad.ClientString() != "unknown" {
		t.Errorf("From with bad RemoteAddr = %+v (%q)", bad, bad.ClientString())
	}
}

func TestParseTrusted(t *testing.T) {
	tests := []struct {
		name    string
		in      []string
		wantErr string // "" = ok
	}{
		{"nil", nil, ""},
		{"v4 and v6", []string{"10.0.0.0/8", "fd00::/8", "192.168.1.5/32", "2001:db8::1/128"}, ""},
		{"surrounding space ok", []string{" 10.0.0.0/8 "}, ""},
		{"bare ip", []string{"10.0.0.5"}, "10.0.0.5/32"},
		{"host bits", []string{"10.0.0.1/8"}, "did you mean 10.0.0.0/8?"},
		{"host bits v6", []string{"fd00::1/8"}, "did you mean fd00::/8?"},
		{"v4 /0", []string{"0.0.0.0/0"}, "trust every peer"},
		{"v6 /0", []string{"::/0"}, "trust every peer"},
		{"mapped", []string{"::ffff:10.0.0.0/104"}, "IPv4 form"},
		{"empty", []string{""}, "entry 0 is empty"},
		{"whitespace", []string{"10.0.0.0/8", "  "}, "entry 1 is empty"},
		{"garbage", []string{"banana/8"}, `entry 0 "banana/8"`},
		{"bad bits", []string{"10.0.0.0/99"}, "not a valid CIDR"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTrusted(tt.in)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(got) != len(tt.in) {
					t.Errorf("got %d prefixes, want %d", len(got), len(tt.in))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateHeader(t *testing.T) {
	tests := []struct {
		name, in string
		wantErr  bool
	}{
		{"empty allowed", "", false},
		{"cf", "CF-Connecting-IP", false},
		{"x-real-ip", "X-Real-IP", false},
		{"space", "Bad Header", true},
		{"colon", "CF-Connecting-IP:", true},
		{"xff", "X-Forwarded-For", true},
		{"xff lower", "x-forwarded-for", true},
		{"non-ascii", "Hé", true},
		{"control", "A\nB", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateHeader(tt.in)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateHeader(%q) = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
		})
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New([]string{"0.0.0.0/0"}, ""); err == nil {
		t.Error("New accepted /0")
	}
	if _, err := New(nil, "x-forwarded-for"); err == nil {
		t.Error("New accepted X-Forwarded-For header")
	}
}

func TestInfoLogAttrs(t *testing.T) {
	direct := Info{Client: netip.MustParseAddr("203.0.113.9"), Peer: netip.MustParseAddr("203.0.113.9")}
	if got := direct.LogAttrs(); len(got) != 2 || got[0] != "client_ip" || got[1] != "203.0.113.9" {
		t.Errorf("direct LogAttrs = %v, want only client_ip=203.0.113.9", got)
	}
	via := Info{
		Client:   netip.MustParseAddr("198.51.100.7"),
		Peer:     netip.MustParseAddr("10.0.0.5"),
		ViaProxy: true,
	}
	want := []any{"client_ip", "198.51.100.7", "peer", "10.0.0.5"}
	got := via.LogAttrs()
	if len(got) != len(want) {
		t.Fatalf("via-proxy LogAttrs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("via-proxy LogAttrs = %v, want %v", got, want)
			break
		}
	}
	if got := (Info{}).LogAttrs(); len(got) != 2 || got[1] != "unknown" {
		t.Errorf("zero Info LogAttrs = %v, want client_ip=unknown only", got)
	}
}
