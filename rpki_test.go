package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustVRP(p string, max uint8, asn uint32) vrp {
	return vrp{prefix: netip.MustParsePrefix(p), maxLen: max, asn: asn}
}

func TestOriginValidation(t *testing.T) {
	vrps := map[vrp]struct{}{
		mustVRP("198.51.100.0/22", 24, 64512): {},
		mustVRP("203.0.113.0/24", 24, 64500):  {},
		mustVRP("192.0.2.0/24", 24, 0):        {}, // AS0: never valid (RFC 6483)
		mustVRP("2001:db8::/32", 48, 64512):   {},
	}
	for _, c := range []struct {
		p    string
		as   uint32
		want rpkiState
	}{
		{"198.51.100.0/24", 64512, rpkiValid},
		{"198.51.100.0/22", 64512, rpkiValid},
		{"198.51.100.0/25", 64512, rpkiInvalid}, // longer than max length
		{"198.51.100.0/24", 64999, rpkiInvalid}, // wrong origin
		{"203.0.113.0/24", 64512, rpkiInvalid},
		{"192.0.2.0/24", 64512, rpkiInvalid},
		{"100.64.0.0/24", 64512, rpkiNotFound},
		{"198.51.96.0/21", 64512, rpkiNotFound}, // shorter than the ROA: not covered
		{"2001:db8:1::/48", 64512, rpkiValid},
		{"2001:db8:1::/56", 64512, rpkiInvalid},
		{"2001:db9::/32", 64512, rpkiNotFound},
	} {
		if got, _ := originValidate(vrps, netip.MustParsePrefix(c.p), c.as); got != c.want {
			t.Errorf("%s from AS%d: %v, want %v", c.p, c.as, got, c.want)
		}
	}
}

// fakeCache is a scripted RTR cache.
type fakeCache struct {
	t        *testing.T
	l        net.Listener
	v0only   bool
	mu       sync.Mutex
	vrps     map[vrp]bool
	serial   uint32
	conns    []net.Conn
	queries  []string
	sessions int
}

func newFakeCache(t *testing.T, v0only bool, vrps ...vrp) *fakeCache {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCache{t: t, l: l, v0only: v0only, vrps: map[vrp]bool{}, serial: 1}
	for _, v := range vrps {
		f.vrps[v] = true
	}
	t.Cleanup(func() {
		l.Close()
		f.mu.Lock()
		for _, c := range f.conns {
			c.Close()
		}
		f.mu.Unlock()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.sessions++
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

func prefixPDU(v byte, x vrp, announce bool) []byte {
	typ, n := byte(rtrIPv4Prefix), 20
	if x.prefix.Addr().Is6() {
		typ, n = rtrIPv6Prefix, 32
	}
	b := make([]byte, 8, n)
	b[0], b[1] = v, typ
	binary.BigEndian.PutUint32(b[4:], uint32(n))
	var fl byte
	if announce {
		fl = 1
	}
	b = append(b, fl, byte(x.prefix.Bits()), x.maxLen, 0)
	b = append(b, x.prefix.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint32(b, x.asn)
}

func (f *fakeCache) dump(c net.Conn, v byte, changes map[vrp]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c.Write([]byte{v, rtrCacheResponse, 0, 7, 0, 0, 0, 8})
	for x, ann := range changes {
		c.Write(prefixPDU(v, x, ann))
	}
	f.writeEOD(c, v)
}

func (f *fakeCache) writeEOD(c net.Conn, v byte) {
	if v == 0 {
		b := []byte{0, rtrEndOfData, 0, 7, 0, 0, 0, 12}
		c.Write(binary.BigEndian.AppendUint32(b, f.serial))
		return
	}
	b := []byte{1, rtrEndOfData, 0, 7, 0, 0, 0, 24}
	b = binary.BigEndian.AppendUint32(b, f.serial)
	b = binary.BigEndian.AppendUint32(b, 3600)
	b = binary.BigEndian.AppendUint32(b, 600)
	c.Write(binary.BigEndian.AppendUint32(b, 7200))
}

func (f *fakeCache) serve(c net.Conn) {
	var pending map[vrp]bool
	for {
		p, err := readRTR(c)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.queries = append(f.queries, map[byte]string{rtrResetQuery: "reset", rtrSerialQuery: "serial"}[p.typ]+string('0'+p.version))
		f.mu.Unlock()
		if f.v0only && p.version != 0 {
			e := []byte{0, rtrErrorReport, 0, rtrErrUnsupportedVersion, 0, 0, 0, 0}
			body := binary.BigEndian.AppendUint32(nil, 8)
			body = append(body, rtrQuery(p.version, p.typ, 0, nil)...)
			body = binary.BigEndian.AppendUint32(body, 3)
			body = append(body, "old"...)
			binary.BigEndian.PutUint32(e[4:], uint32(8+len(body)))
			c.Write(append(e, body...))
			c.Close()
			return
		}
		switch p.typ {
		case rtrResetQuery:
			f.mu.Lock()
			all := map[vrp]bool{}
			for v := range f.vrps {
				all[v] = true
			}
			f.mu.Unlock()
			f.dump(c, p.version, all)
		case rtrSerialQuery:
			f.mu.Lock()
			ch := pending
			pending = nil
			f.mu.Unlock()
			f.dump(c, p.version, ch)
		}
		_ = pending
	}
}

// change applies an update and notifies every connected router.
func (f *fakeCache) change(add, del []vrp) {
	f.mu.Lock()
	f.serial++
	for _, v := range add {
		f.vrps[v] = true
	}
	for _, v := range del {
		delete(f.vrps, v)
	}
	conns := append([]net.Conn(nil), f.conns...)
	f.mu.Unlock()
	// The simplest correct cache: tell routers to reset.
	for _, c := range conns {
		c.Write([]byte{1, rtrCacheReset, 0, 0, 0, 0, 0, 8})
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRTRClient(t *testing.T) {
	good, bad := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	none := netip.MustParsePrefix("100.64.0.0/24")
	f := newFakeCache(t, false,
		mustVRP("198.51.100.0/22", 24, 64512),
		mustVRP("203.0.113.0/24", 24, 64500),
		mustVRP("10.0.0.0/8", 24, 1), // irrelevant: must not be kept
	)
	changes := make(chan struct{}, 10)
	c := newRTRClient(f.l.Addr().String(), []netip.Prefix{good, bad, none}, func() { changes <- struct{}{} })
	defer c.stop()
	<-changes
	for p, want := range map[netip.Prefix]rpkiState{good: rpkiValid, bad: rpkiInvalid, none: rpkiNotFound} {
		if s, _ := c.state(p, 64512); s != want {
			t.Errorf("%s: %v, want %v", p, s, want)
		}
	}
	if s, _ := c.state(netip.MustParsePrefix("192.0.2.0/24"), 64512); s != rpkiUnknown {
		t.Errorf("a prefix we never asked about should be unknown, got %v", s)
	}
	c.mu.Lock()
	if len(c.vrps) != 2 || c.version != 1 || c.refresh != time.Hour {
		t.Errorf("kept %d VRPs (want 2), version %d, refresh %v", len(c.vrps), c.version, c.refresh)
	}
	c.mu.Unlock()

	// The ROA gets fixed at the cache: the router hears about it.
	f.change([]vrp{mustVRP("203.0.113.0/24", 24, 64512)}, []vrp{mustVRP("203.0.113.0/24", 24, 64500)})
	<-changes
	if s, _ := c.state(bad, 64512); s != rpkiValid {
		t.Errorf("after the fix: %v", s)
	}

	// A new prefix on reload: unknown until the cache has resent everything.
	extra := netip.MustParsePrefix("198.51.101.0/24")
	c.setInterest([]netip.Prefix{good, bad, none, extra})
	waitFor(t, "resync for a new prefix", func() bool { s, _ := c.state(extra, 64512); return s == rpkiValid })
	if !strings.Contains(c.status(), "in sync (RTR version 1") {
		t.Errorf("status: %s", c.status())
	}

	// The cache goes away: data is kept until it expires.
	f.l.Close()
	f.mu.Lock()
	for _, cn := range f.conns {
		cn.Close()
	}
	f.mu.Unlock()
	waitFor(t, "disconnect", func() bool { return strings.Contains(c.status(), "not connected") })
	if s, _ := c.state(good, 64512); s != rpkiValid {
		t.Errorf("data should outlive the connection until it expires: %v", s)
	}
	c.mu.Lock()
	c.lastSync = time.Now().Add(-3 * time.Hour)
	c.mu.Unlock()
	if s, _ := c.state(good, 64512); s != rpkiUnknown || !strings.Contains(c.status(), "expired") {
		t.Errorf("expired data should be unknown: %v, %s", s, c.status())
	}
}

func TestRTRVersion0Fallback(t *testing.T) {
	f := newFakeCache(t, true, mustVRP("198.51.100.0/24", 24, 64512))
	changes := make(chan struct{}, 4)
	p := netip.MustParsePrefix("198.51.100.0/24")
	c := newRTRClient(f.l.Addr().String(), []netip.Prefix{p}, func() { changes <- struct{}{} })
	defer c.stop()
	select {
	case <-changes:
	case <-time.After(5 * time.Second):
		t.Fatalf("no sync with a version 0 cache: %s", c.status())
	}
	if s, _ := c.state(p, 64512); s != rpkiValid {
		t.Errorf("state %v", s)
	}
	f.mu.Lock()
	q := strings.Join(f.queries, " ")
	f.mu.Unlock()
	if !strings.HasPrefix(q, "reset1 reset0") || !strings.Contains(c.status(), "version 0") {
		t.Errorf("queries %q, status %s", q, c.status())
	}
}

func TestRPKIStrictHoldsBackInvalid(t *testing.T) {
	f := newFakeCache(t, false, mustVRP("198.51.100.0/24", 24, 64500))
	cfg, err := parseConfig("local-as 64512\nrouter-id 192.0.2.1\nrpki-cache " + f.l.Addr().String() +
		"\nrpki-strict yes\nneighbor 192.0.2.254 {\n remote-as 64500\n}\nannounce 198.51.100.0/24\nannounce 100.64.0.0/24\n")
	if err != nil {
		t.Fatal(err)
	}
	rt := &routes{cur: map[netip.Prefix]route{}}
	an := newAnnouncer(cfg, rt)
	c := newRTRClient(cfg.rpkiCache, prefixesOf(cfg), an.rpkiChanged)
	defer c.stop()
	an.setRPKI(c)
	waitFor(t, "sync", func() bool { an.tick(); return len(rt.snapshot()) == 1 })
	if _, ok := rt.snapshot()[netip.MustParsePrefix("100.64.0.0/24")]; !ok {
		t.Fatalf("not-found prefixes are still announced: %v", rt.snapshot())
	}
	st := strings.Join(an.status(), "\n")
	if !strings.Contains(st, "198.51.100.0/24: static, RPKI invalid (held back by rpki-strict)") || !strings.Contains(st, "100.64.0.0/24: static, RPKI not-found") {
		t.Errorf("status:\n%s", st)
	}
	// The ROA is fixed: the prefix goes out.
	f.change([]vrp{mustVRP("198.51.100.0/24", 24, 64512)}, nil)
	waitFor(t, "announce after the fix", func() bool { an.tick(); return len(rt.snapshot()) == 2 })

	// Without strict, invalid prefixes are only warned about.
	cfg2, _ := parseConfig("local-as 64999\nrouter-id 192.0.2.1\nrpki-cache " + f.l.Addr().String() +
		"\nneighbor 192.0.2.254 {\n remote-as 64500\n}\nannounce 198.51.100.0/24\n")
	rt2 := &routes{cur: map[netip.Prefix]route{}}
	an2 := newAnnouncer(cfg2, rt2)
	c2 := newRTRClient(cfg2.rpkiCache, prefixesOf(cfg2), an2.rpkiChanged)
	defer c2.stop()
	an2.setRPKI(c2)
	waitFor(t, "sync", func() bool {
		an2.tick()
		s, _ := c2.state(netip.MustParsePrefix("198.51.100.0/24"), 64999)
		return s == rpkiInvalid
	})
	if len(rt2.snapshot()) != 1 {
		t.Fatal("without rpki-strict an invalid prefix must still be announced")
	}
	if _, err := parseConfig("local-as 1\nrouter-id 192.0.2.1\nrpki-strict yes\nneighbor 192.0.2.254 {\n remote-as 2\n}\nannounce 198.51.100.0/24\n"); err == nil {
		t.Fatal("rpki-strict without rpki-cache accepted")
	}
}

func FuzzRTRPDU(f *testing.F) {
	f.Add(prefixPDU(1, mustVRP("198.51.100.0/24", 24, 64512), true))
	f.Add(prefixPDU(1, mustVRP("2001:db8::/32", 48, 64512), false))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := readRTR(strings.NewReader(string(b)))
		if err != nil {
			return
		}
		if p.typ == rtrIPv4Prefix || p.typ == rtrIPv6Prefix {
			parseRTRPrefix(p)
		}
		rtrErrorText(p.body)
		_ = io.EOF
	})
}

// An RPKI update re-evaluates routes but must not count as a round of
// health checks: rise and fall keep their timing.
func TestRPKIUpdateIsNotAHealthRound(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg, err := parseConfig("local-as 64512\nrouter-id 192.0.2.1\nrise 2\nneighbor 192.0.2.254 {\n remote-as 64500\n}\n" +
		"announce 198.51.100.0/24 {\n check tcp " + l.Addr().String() + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	rt := &routes{cur: map[netip.Prefix]route{}}
	an := newAnnouncer(cfg, rt)
	an.tickWith(true)
	for i := 0; i < 5; i++ {
		an.tickWith(false)
	}
	if len(rt.snapshot()) != 0 {
		t.Fatal("re-evaluations counted towards rise")
	}
	an.tickWith(true)
	if len(rt.snapshot()) != 1 {
		t.Fatal("second real round should bring the prefix up")
	}
}
