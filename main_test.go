package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// update builds an UPDATE body from withdrawn routes, attributes and NLRI.
func update(withdrawn, attrs, nlri []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(withdrawn)))
	b = append(b, withdrawn...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
	b = append(b, attrs...)
	return append(b, nlri...)
}

func nlri(ps ...string) []byte {
	var b []byte
	for _, p := range ps {
		b = appendNLRI(b, netip.MustParsePrefix(p))
	}
	return b
}

func v4attrs(nh string) []byte {
	a := appendAttr(nil, flagTransitive, attrOrigin, []byte{0})
	a = appendAttr(a, flagTransitive, attrASPath, []byte{2, 1, 0, 0, 0xFB, 0xF6})
	if nh != "" {
		a = appendAttr(a, flagTransitive, attrNextHop, netip.MustParseAddr(nh).AsSlice())
	}
	return a
}

func mpReach(nh string, ps ...string) []byte {
	v := []byte{0, afiIPv6, safiUnicast, 16}
	v = append(v, netip.MustParseAddr(nh).AsSlice()...)
	v = append(append(v, 0), nlri(ps...)...)
	return appendAttr(nil, flagOptional, attrMPReach, v)
}

func TestDefaultInUpdate(t *testing.T) {
	gw4, gw6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	ext := appendAttr(nil, flagTransitive|flagExtLen, attrOrigin, []byte{0}) // extended length on a short attribute
	ext[2], ext = 0, append(ext[:2], append([]byte{0, 1}, ext[3:]...)...)
	cases := []struct {
		name    string
		v4      bool
		b       []byte
		ann, wd bool
		nh      netip.Addr
		err     bool
	}{
		{"v4 default", true, update(nil, v4attrs("192.0.2.1"), nlri("0.0.0.0/0")), true, false, gw4, false},
		{"v4 default among others", true, update(nil, v4attrs("192.0.2.1"), nlri("10.0.0.0/8", "0.0.0.0/0", "192.168.0.0/16")), true, false, gw4, false},
		{"v4 other prefixes only", true, update(nil, v4attrs("192.0.2.1"), nlri("10.0.0.0/8")), false, false, gw4, false},
		{"v4 withdraw default", true, update(nlri("0.0.0.0/0"), nil, nil), false, true, netip.Addr{}, false},
		{"v4 default without next hop", true, update(nil, v4attrs(""), nlri("0.0.0.0/0")), false, false, netip.Addr{}, true},
		{"v4 prefix length 33", true, update(nil, v4attrs("192.0.2.1"), []byte{33, 1, 2, 3, 4, 5}), false, false, netip.Addr{}, true},
		{"v4 truncated prefix", true, update(nil, v4attrs("192.0.2.1"), []byte{24, 10}), false, false, netip.Addr{}, true},
		{"v4 attribute longer than message", true, append(update(nil, nil, nil)[:2], 0, 9, 0x40, 1, 7, 0), false, false, netip.Addr{}, true},
		{"v4 extended length attribute", true, update(nil, append(ext, v4attrs("192.0.2.1")...), nlri("0.0.0.0/0")), true, false, gw4, false},
		{"v4 session ignores IPv6 default", true, update(nil, mpReach("2001:db8::1", "::/0"), nil), false, false, netip.Addr{}, false},
		{"v6 default", false, update(nil, mpReach("2001:db8::1", "::/0"), nil), true, false, gw6, false},
		{"v6 other prefixes only", false, update(nil, mpReach("2001:db8::1", "2001:db8::/32"), nil), false, false, gw6, false},
		{"v6 withdraw default", false, update(nil, appendAttr(nil, flagOptional, attrMPUnreach, append([]byte{0, afiIPv6, safiUnicast}, nlri("::/0")...)), nil), false, true, netip.Addr{}, false},
		{"v6 session ignores IPv4 default", false, update(nil, v4attrs("192.0.2.1"), nlri("0.0.0.0/0")), false, false, netip.Addr{}, false},
		{"empty", true, nil, false, false, netip.Addr{}, true},
	}
	for _, c := range cases {
		ann, wd, nh, err := defaultInUpdate(c.b, c.v4)
		if (err != nil) != c.err || (err == nil && (ann != c.ann || wd != c.wd || (c.ann && nh != c.nh))) {
			t.Errorf("%s: got announced=%v withdrawn=%v nh=%v err=%v", c.name, ann, wd, nh, err)
		}
	}
}

func FuzzDefaultInUpdate(f *testing.F) {
	f.Add(update(nil, v4attrs("192.0.2.1"), nlri("0.0.0.0/0")), true)
	f.Add(update(nil, mpReach("2001:db8::1", "::/0"), nil), false)
	f.Fuzz(func(t *testing.T, b []byte, v4 bool) {
		ann, _, nh, err := defaultInUpdate(b, v4)
		if err == nil && ann && !nh.IsValid() {
			t.Fatal("announced default without a next hop")
		}
	})
}

func FuzzReadMsg(f *testing.F) {
	f.Add(newMsg(msgKeepalive, nil))
	f.Add(buildOpen(64512, 90, netip.MustParseAddr("192.0.2.1"), []family{famV4, famV6}, grCap(120, true, []family{famV4})))
	f.Fuzz(func(t *testing.T, b []byte) {
		typ, body, err := readMsg(bytes.NewReader(b))
		if err == nil && typ == msgOpen {
			parseOpen(body)
		}
		if err == nil && typ == msgNotification {
			describeNotification(body)
		}
	})
}

func TestOpenRoundTrip(t *testing.T) {
	m := buildOpen(4200000000, 90, netip.MustParseAddr("192.0.2.1"), []family{famV4, famV6}, grCap(300, true, []family{famV4, famV6}))
	typ, body, err := readMsg(bytes.NewReader(m))
	if err != nil || typ != msgOpen {
		t.Fatal(typ, err)
	}
	po, err := parseOpen(body)
	if err != nil || po.as != 4200000000 || !po.as4 || !po.mp[famV4] || !po.mp[famV6] || po.hold != 90 {
		t.Fatalf("%+v %v", po, err)
	}
	if !po.gr || po.grTime != 300 || !po.grFwd[famV4] || !po.grFwd[famV6] {
		t.Fatalf("graceful restart capability lost: %+v", po)
	}
	if binary.BigEndian.Uint16(body[1:]) != asTrans {
		t.Fatal("4-byte AS not sent as AS_TRANS in the 2-byte field")
	}
}

func TestConfigErrors(t *testing.T) {
	base := "local-as 64512\nrouter-id 192.0.2.1\nneighbor 192.0.2.254 {\n remote-as 64500\n}\n"
	for name, c := range map[string]string{
		"host bits":       base + "announce 198.51.100.1/24\n",
		"default route":   base + "announce 0.0.0.0/0\n",
		"duplicate":       base + "announce 198.51.100.0/24\nannounce 198.51.100.0/24\n",
		"no announce":     base,
		"bad check":       base + "announce 198.51.100.0/24 {\n check http 1.2.3.4\n}\n",
		"metric clash":    "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.1 {\n remote-as 1\n default-metric 50\n}\nneighbor 192.0.2.2 {\n remote-as 2\n default-metric 50\n}\n",
		"orphan setting":  "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.1 {\n remote-as 1\n accept-default no\n default-metric 5\n}\n",
		"reserved table":  "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.1 {\n remote-as 1\n accept-default yes\n default-table 255\n}\n",
		"unclosed block":  base + "announce 198.51.100.0/24 {\n",
		"AS_TRANS as own": strings.Replace(base, "64512", "23456", 1) + "announce 198.51.100.0/24\n",
	} {
		if _, err := parseConfig(c); err == nil {
			t.Errorf("%s: accepted a bad configuration", name)
		}
	}
	cfg, err := parseConfig(base + "announce 198.51.100.0/24 {\n check dns 198.51.100.53 example.com\n community 64512:53\n}\nannounce 2001:db8::/32\n")
	if err != nil || len(cfg.announces) != 2 || cfg.neighbors[0].holdTime != defaultHold {
		t.Fatalf("good configuration rejected: %v", err)
	}
}

func TestDefaultOnByDefault(t *testing.T) {
	cfg, err := parseConfig(`local-as 64512
router-id 192.0.2.1
announce 198.51.100.0/24
neighbor 192.0.2.1 {
  remote-as 1
}
neighbor 192.0.2.2 {
  remote-as 2
  default-metric 20
}
neighbor 192.0.2.3 {
  remote-as 3
}
neighbor 192.0.2.4 {
  remote-as 4
  accept-default no
}
neighbor 2001:db8::1 {
  remote-as 5
}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		on     bool
		metric uint32
	}{{true, 21}, {true, 20}, {true, 22}, {false, 0}, {true, 20}}
	for i, n := range cfg.neighbors {
		if n.acceptDefault != want[i].on || n.defMetric != want[i].metric || (n.acceptDefault && n.defTable != 254) {
			t.Errorf("neighbor %s: accept=%v metric=%d table=%d, want accept=%v metric=%d", n.addr, n.acceptDefault, n.defMetric, n.defTable, want[i].on, want[i].metric)
		}
	}
}

// TestKernelRoute installs and removes a real default route. It needs root
// and a spare interface: SANCAK_TEST_IFACE=ifb0 SANCAK_TEST_GW=10.250.0.9
func TestKernelRoute(t *testing.T) {
	ifn, gw := os.Getenv("SANCAK_TEST_IFACE"), os.Getenv("SANCAK_TEST_GW")
	if ifn == "" || gw == "" || os.Geteuid() != 0 {
		t.Skip("set SANCAK_TEST_IFACE and SANCAK_TEST_GW and run as root")
	}
	n := &neighbor{addr: netip.MustParseAddr(gw), acceptDefault: true, defMetric: 4242, defTable: 101, defIface: ifn}
	dm := newDefaultManager()
	s := &session{n: n, dm: dm}
	s.setDefault(n.addr)
	if s.defGW != n.addr {
		t.Fatal("route not installed")
	}
	idx := 0
	if ifc, err := net.InterfaceByName(ifn); err == nil {
		idx = ifc.Index
	}
	r := kernelRoute{v4: true, hops: []nexthop{{n.addr, idx}}, metric: 4242, table: 101}
	if err := netlinkDo(r.msg(rtmNewRoute, nlmFCreate|nlmFExcl)); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("second install should fail with EEXIST, got %v", err)
	}
	s.setDefault(netip.Addr{})
	del := kernelRoute{v4: true, metric: 4242, table: 101}
	if err := netlinkDo(del.msg(rtmDelRoute, 0)); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("route still present after removal: %v", err)
	}
	s.setDefault(n.addr)
	newDefaultManager().cleanup(n)
	if err := netlinkDo(del.msg(rtmDelRoute, 0)); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("stale cleanup left the route: %v", err)
	}

	// ECMP: two neighbors sharing a table and metric share one route.
	gw2 := netip.MustParseAddr(gw).Next()
	n2 := &neighbor{addr: gw2, acceptDefault: true, defMetric: 4242, defTable: 101, defIface: ifn}
	dm = newDefaultManager()
	s, s2 := &session{n: n, dm: dm}, &session{n: n2, dm: dm}
	s.setDefault(n.addr)
	s2.setDefault(n2.addr)
	out, _ := exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "nexthop via "+gw) || !strings.Contains(string(out), "nexthop via "+gw2.String()) {
		t.Fatalf("no multipath route with both next hops: %s", out)
	}
	s.setDefault(netip.Addr{})
	out, _ = exec.Command("ip", "route", "show", "table", "101").Output()
	if strings.Contains(string(out), "nexthop") || !strings.Contains(string(out), "via "+gw2.String()) {
		t.Fatalf("after one neighbor left, expected a single next hop: %s", out)
	}
	if !s2.defGW.IsValid() {
		t.Fatal("remaining neighbor lost its route")
	}
	// Graceful restart: a new manager adopts the route and replaces it in place.
	dm2 := newDefaultManager()
	dm2.adopt([]*neighbor{n, n2})
	s3 := &session{n: n, dm: dm2}
	s3.setDefault(n.addr)
	out, _ = exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "via "+gw+" ") || strings.Contains(string(out), gw2.String()) {
		t.Fatalf("adopted route not replaced in place: %s", out)
	}
	dm2.removeAll()
	if err := netlinkDo(del.msg(rtmDelRoute, 0)); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("removeAll left the route: %v", err)
	}

	// A route someone else owns in the same table and metric is never replaced.
	s = &session{n: n, dm: newDefaultManager()}
	other := exec.Command("ip", "route", "add", "default", "via", gw, "dev", ifn, "onlink", "table", "101", "metric", "4242", "proto", "static")
	if out, err := other.CombinedOutput(); err != nil {
		t.Fatalf("planting a static route: %v %s", err, out)
	}
	defer exec.Command("ip", "route", "del", "default", "table", "101", "metric", "4242").Run()
	s.setDefault(n.addr)
	if s.defGW.IsValid() {
		t.Fatal("claimed to install over another route")
	}
	out, _ = exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "proto static") {
		t.Fatalf("the static route was replaced: %s", out)
	}
	newDefaultManager().cleanup(n) // must only delete Sancak's own routes
	out, _ = exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "proto static") {
		t.Fatalf("stale cleanup deleted a route it does not own: %s", out)
	}
}

func TestEndOfRIB(t *testing.T) {
	for _, f := range []family{famV4, famV6} {
		_, body, err := readMsg(bytes.NewReader(endOfRIB(f)))
		if err != nil || !isEndOfRIB(body, f == famV4) || isEndOfRIB(body, f != famV4) {
			t.Fatalf("End-of-RIB for %v not recognised: %x %v", f, body, err)
		}
		if ann, wd, _, err := defaultInUpdate(body, f == famV4); ann || wd || err != nil {
			t.Fatalf("End-of-RIB read as a default route change")
		}
	}
	if isEndOfRIB(update(nil, v4attrs("192.0.2.1"), nlri("0.0.0.0/0")), true) {
		t.Fatal("an announcement taken for End-of-RIB")
	}
}

func TestTCPAOLayout(t *testing.T) {
	b, err := tcpAOAdd(netip.MustParseAddr("192.0.2.7"), "aes-128-cmac", 5, 6, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if binary.NativeEndian.Uint16(b[0:]) != syscall.AF_INET || !bytes.Equal(b[4:8], []byte{192, 0, 2, 7}) {
		t.Error("address")
	}
	if string(bytes.TrimRight(b[128:192], "\x00")) != "cmac(aes128)" {
		t.Error("algorithm name")
	}
	if b[202] != 32 || b[203] != 5 || b[204] != 6 || b[205] != 12 || b[207] != 6 || string(b[208:214]) != "secret" {
		t.Errorf("fields: % x", b[200:214])
	}
	if binary.NativeEndian.Uint32(b[196:]) == 0 {
		t.Error("set_current/set_rnext not set")
	}
	b, _ = tcpAOAdd(netip.MustParseAddr("2001:db8::7"), "hmac-sha256", 1, 1, "k")
	if binary.NativeEndian.Uint16(b[0:]) != syscall.AF_INET6 || b[8] != 0x20 || b[23] != 7 || b[202] != 128 || b[205] != 16 {
		t.Errorf("IPv6 key: % x", b[:24])
	}
	if _, err := tcpAOAdd(netip.MustParseAddr("192.0.2.7"), "md5", 1, 1, "k"); err == nil {
		t.Error("unknown algorithm accepted")
	}
}

func TestBFDPacket(t *testing.T) {
	p := bfdPacket{diag: 3, state: bfdUp, poll: true, mult: 3, myDisc: 7, yourDisc: 9,
		desiredTx: 300 * time.Millisecond, reqRx: 300 * time.Millisecond}
	q, err := parseBFD(p.marshal())
	if err != nil || *q != p {
		t.Fatalf("%+v %v", q, err)
	}
	bad := func(f func(b []byte)) []byte { b := p.marshal(); f(b); return b }
	for name, b := range map[string][]byte{
		"short":       p.marshal()[:20],
		"version":     bad(func(b []byte) { b[0] = 2 << 5 }),
		"auth":        bad(func(b []byte) { b[1] |= 0x04 }),
		"multipoint":  bad(func(b []byte) { b[1] |= 0x01 }),
		"mult 0":      bad(func(b []byte) { b[2] = 0 }),
		"my disc 0":   bad(func(b []byte) { b[4], b[5], b[6], b[7] = 0, 0, 0, 0 }),
		"your disc 0": bad(func(b []byte) { b[8], b[9], b[10], b[11] = 0, 0, 0, 0 }),
		"P and F":     bad(func(b []byte) { b[1] |= 0x10 }),
		"length":      bad(func(b []byte) { b[3] = 40 }),
	} {
		if _, err := parseBFD(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzBFD(f *testing.F) {
	p := bfdPacket{state: bfdDown, mult: 3, myDisc: 1}
	f.Add(p.marshal())
	f.Fuzz(func(t *testing.T, b []byte) { parseBFD(b) })
}

// TestBFDSessions runs two BFD sessions against each other over loopback,
// then silences one and checks the other notices.
func TestBFDSessions(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("binds port 3784; run as root")
	}
	a, b := netip.MustParseAddr("127.0.0.21"), netip.MustParseAddr("127.0.0.22")
	h := newBFDHub()
	na := &neighbor{addr: b, bfd: true, bfdInterval: 50 * time.Millisecond, bfdMult: 3}
	nb := &neighbor{addr: a, bfd: true, bfdInterval: 50 * time.Millisecond, bfdMult: 3}
	sa, err := h.start(na, a, false)
	if err != nil {
		t.Fatal(err)
	}
	sb, err := h.start(nb, b, false)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for sa.State() != "Up" || sb.State() != "Up" {
		if time.Now().After(deadline) {
			t.Fatalf("not up: %s %s", sa.State(), sb.State())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// An administrative stop is not a failure, but it does take the
	// other side down.
	sb.stop()
	select {
	case <-sa.down:
	case <-time.After(2 * time.Second):
		t.Fatal("peer stop not noticed")
	}
	sa.stop()
}

func TestMultipathConfig(t *testing.T) {
	cfg, err := parseConfig(`local-as 64512
router-id 192.0.2.1
multipath yes
graceful-restart 120
announce 198.51.100.0/24
neighbor 192.0.2.1 {
  remote-as 1
  bfd yes
}
neighbor 192.0.2.2 {
  remote-as 2
  tcp-ao-key "k"
  tcp-ao-id 3
  tcp-ao-recv-id 4
}
neighbor 192.0.2.3 {
  remote-as 3
  default-metric 50
}
`)
	if err != nil {
		t.Fatal(err)
	}
	ns := cfg.neighbors
	if ns[0].defMetric != 20 || ns[1].defMetric != 20 || ns[2].defMetric != 50 {
		t.Errorf("multipath metrics: %d %d %d", ns[0].defMetric, ns[1].defMetric, ns[2].defMetric)
	}
	if !ns[0].bfd || ns[0].bfdInterval != 300*time.Millisecond || ns[0].bfdMult != 3 || ns[0].bfdIsMultihop(64512) {
		t.Errorf("bfd defaults: %+v", ns[0])
	}
	if ns[1].aoAlg != "hmac-sha1" || ns[1].aoSendID != 3 || ns[1].aoRecvID != 4 {
		t.Errorf("tcp-ao: %+v", ns[1])
	}
	if cfg.grTime != 120 || !cfg.multipath {
		t.Error("globals")
	}
	for name, c := range map[string]string{
		"md5 and ao":  "neighbor 192.0.2.1 {\n remote-as 1\n password x\n tcp-ao-key y\n}\n",
		"ao no key":   "neighbor 192.0.2.1 {\n remote-as 1\n tcp-ao-id 1\n}\n",
		"ao alg":      "neighbor 192.0.2.1 {\n remote-as 1\n tcp-ao-key y\n tcp-ao-algorithm md5\n}\n",
		"bfd orphan":  "neighbor 192.0.2.1 {\n remote-as 1\n bfd-interval 100ms\n}\n",
		"bfd fast":    "neighbor 192.0.2.1 {\n remote-as 1\n bfd yes\n bfd-interval 1ms\n}\n",
		"gr too long": "graceful-restart 5000\nneighbor 192.0.2.1 {\n remote-as 1\n}\n",
	} {
		if _, err := parseConfig("local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\n" + c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnnouncerReload(t *testing.T) {
	base := "local-as 64512\nrouter-id 192.0.2.1\nshutdown-delay 10m\nneighbor 192.0.2.254 {\n remote-as 64500\n}\n"
	cfg, _ := parseConfig(base + "announce 198.51.100.0/24\nannounce 203.0.113.0/24\n")
	rt := &routes{cur: map[netip.Prefix]route{}}
	an := newAnnouncer(cfg, rt)
	an.tick()
	cfg2, err := parseConfig(base + "announce 198.51.100.0/24 {\n community 1:2\n}\nannounce 192.0.2.0/24\n")
	if err != nil {
		t.Fatal(err)
	}
	an.reload(cfg2)
	an.tick()
	got := rt.snapshot()
	p := netip.MustParsePrefix
	if r, ok := got[p("198.51.100.0/24")]; !ok || r.gshut || len(r.a.communities) != 1 {
		t.Errorf("kept prefix: %+v", r)
	}
	if r, ok := got[p("203.0.113.0/24")]; !ok || !r.gshut {
		t.Errorf("removed prefix should be draining with the graceful-shutdown community: %+v %v", r, ok)
	}
	if _, ok := got[p("192.0.2.0/24")]; !ok {
		t.Error("new prefix without checks not announced")
	}
	select {
	case <-an.settled:
	default:
		t.Error("not settled")
	}
}

func TestAnnounceOnly(t *testing.T) {
	base := "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nannounce 2001:db8::/32\nannounce 203.0.113.0/24\n"
	cfg, err := parseConfig(base + "neighbor 192.0.2.9 {\n remote-as 1\n announce-only 203.0.113.0/24 198.51.100.0/24\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	n := cfg.neighbors[0]
	if n.only != "198.51.100.0/24 203.0.113.0/24" || len(n.onlySet()) != 2 {
		t.Fatalf("only = %q", n.only)
	}
	for name, c := range map[string]string{
		"unknown prefix": "neighbor 192.0.2.9 {\n remote-as 1\n announce-only 10.0.0.0/8\n}\n",
		"host bits":      "neighbor 192.0.2.9 {\n remote-as 1\n announce-only 198.51.100.1/24\n}\n",
		"empty":          "neighbor 192.0.2.9 {\n remote-as 1\n announce-only\n}\n",
	} {
		if _, err := parseConfig(base + c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if cfg, _ := parseConfig(base + "neighbor 192.0.2.9 {\n remote-as 1\n}\n"); cfg.neighbors[0].onlySet() != nil {
		t.Error("no announce-only should mean everything")
	}
}

func TestMD5Advice(t *testing.T) {
	cfg, err := parseConfig("local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\n" +
		"neighbor 192.0.2.1 {\n remote-as 1\n password short\n}\n" +
		"neighbor 192.0.2.2 {\n remote-as 2\n tcp-ao-key \"a long secret for ao\"\n}\n" +
		"neighbor 192.0.2.3 {\n remote-as 3\n password \"a long enough md5 secret\"\n}\n" +
		"neighbor 192.0.2.4 {\n remote-as 4\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	adv := md5Advice(cfg, false)
	if len(adv) != 2 || !strings.Contains(adv[0], "192.0.2.1") || !strings.Contains(adv[0], "16 characters") ||
		strings.Contains(adv[1], "16 characters") || !strings.Contains(adv[1], "Linux 6.7") {
		t.Fatalf("advice: %q", adv)
	}
	if adv := md5Advice(cfg, true); !strings.Contains(adv[0], "This kernel supports TCP-AO") {
		t.Fatalf("advice with TCP-AO: %q", adv)
	}
	t.Logf("this kernel has TCP-AO: %v", kernelHasAO())
}
