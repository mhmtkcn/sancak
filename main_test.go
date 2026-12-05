package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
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
	f.Add(buildOpen(64512, 90, netip.MustParseAddr("192.0.2.1"), []family{famV4, famV6}))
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
	m := buildOpen(4200000000, 90, netip.MustParseAddr("192.0.2.1"), []family{famV4, famV6})
	typ, body, err := readMsg(bytes.NewReader(m))
	if err != nil || typ != msgOpen {
		t.Fatal(typ, err)
	}
	po, err := parseOpen(body)
	if err != nil || po.as != 4200000000 || !po.as4 || !po.mp[famV4] || !po.mp[famV6] || po.hold != 90 {
		t.Fatalf("%+v %v", po, err)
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
		"metric clash":    "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.1 {\n remote-as 1\n accept-default yes\n}\nneighbor 192.0.2.2 {\n remote-as 2\n accept-default yes\n}\n",
		"orphan setting":  "local-as 64512\nrouter-id 192.0.2.1\nannounce 198.51.100.0/24\nneighbor 192.0.2.1 {\n remote-as 1\n default-metric 5\n}\n",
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

// TestKernelRoute installs and removes a real default route. It needs root
// and a spare interface: SANCAK_TEST_IFACE=ifb0 SANCAK_TEST_GW=10.250.0.9
func TestKernelRoute(t *testing.T) {
	ifn, gw := os.Getenv("SANCAK_TEST_IFACE"), os.Getenv("SANCAK_TEST_GW")
	if ifn == "" || gw == "" || os.Geteuid() != 0 {
		t.Skip("set SANCAK_TEST_IFACE and SANCAK_TEST_GW and run as root")
	}
	n := &neighbor{addr: netip.MustParseAddr(gw), acceptDefault: true, defMetric: 4242, defTable: 101, defIface: ifn}
	s := &session{n: n}
	s.setDefault(n.addr)
	if s.defGW != n.addr {
		t.Fatal("route not installed")
	}
	r := kernelRoute{v4: true, gw: n.addr, metric: 4242, table: 101}
	if err := netlinkDo(r.msg(rtmNewRoute, nlmFCreate|nlmFExcl)); !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("second install should fail with EEXIST, got %v", err)
	}
	s.setDefault(netip.Addr{})
	if err := netlinkDo(r.msg(rtmDelRoute, 0)); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("route still present after removal: %v", err)
	}
	s.setDefault(n.addr)
	removeStaleDefault(n)
	if err := netlinkDo(r.msg(rtmDelRoute, 0)); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("stale cleanup left the route: %v", err)
	}

	// A route someone else owns in the same table and metric is never replaced.
	s = &session{n: n}
	other := exec.Command("ip", "route", "add", "default", "via", gw, "dev", ifn, "onlink", "table", "101", "metric", "4242", "proto", "static")
	if out, err := other.CombinedOutput(); err != nil {
		t.Fatalf("planting a static route: %v %s", err, out)
	}
	defer exec.Command("ip", "route", "del", "default", "table", "101", "metric", "4242").Run()
	s.setDefault(n.addr)
	if s.defGW.IsValid() {
		t.Fatal("claimed to install over another route")
	}
	out, _ := exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "proto static") {
		t.Fatalf("the static route was replaced: %s", out)
	}
	removeStaleDefault(n) // must only delete Sancak's own routes
	out, _ = exec.Command("ip", "route", "show", "table", "101").Output()
	if !strings.Contains(string(out), "proto static") {
		t.Fatalf("stale cleanup deleted a route it does not own: %s", out)
	}
}
