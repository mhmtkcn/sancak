// Sancak - a small, announce-only BGP speaker for anycast services.
//
// One static binary, no dependencies outside the Go standard library.
// It opens BGP sessions to your routers, announces the prefixes in its
// configuration while their health checks pass, and withdraws them when
// they fail. It never accepts, stores or passes on routes from anyone:
// every UPDATE it receives is discarded unread. See README.md.
package main

import (
	"bufio"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const (
	msgOpen         = 1
	msgUpdate       = 2
	msgNotification = 3
	msgKeepalive    = 4
	msgRouteRefresh = 5

	headerLen = 19
	maxMsgLen = 4096

	afiIPv4     = 1
	afiIPv6     = 2
	safiUnicast = 1

	capMP           = 1
	capRouteRefresh = 2
	capAS4          = 65

	attrOrigin    = 1
	attrASPath    = 2
	attrNextHop   = 3
	attrMED       = 4
	attrLocalPref = 5
	attrCommunity = 8
	attrMPReach   = 14
	attrMPUnreach = 15
	attrLargeComm = 32

	flagOptional   = 0x80
	flagTransitive = 0x40
	flagExtLen     = 0x10

	asTrans          = 23456
	gracefulShutdown = 0xFFFF0000 // community 65535:0 (RFC 8326)

	tcpMD5Sig       = 14 // TCP_MD5SIG
	ipMinTTL        = 21 // IP_MINTTL
	ipv6MinHopCount = 73 // IPV6_MINHOPCOUNT

	defaultHold = 90
	writeWait   = 10 * time.Second
)

// ---------------------------------------------------------------- config

type neighbor struct {
	addr        netip.Addr
	port        uint16
	remoteAS    uint32
	localAddr   netip.Addr
	password    string
	ttlSecurity bool
	multihop    int
	holdTime    uint16
	v6NextHop   netip.Addr // lets an IPv4 session carry IPv6 prefixes
	desc        string

	// Optional: accept a default route from this neighbor and install it in
	// the kernel. Nothing else is ever accepted.
	acceptDefault bool
	defMetric     uint32
	defTable      uint32
	defIface      string
}

func (n *neighbor) String() string {
	if n.desc != "" {
		return fmt.Sprintf("%s (%s)", n.addr, n.desc)
	}
	return n.addr.String()
}

type check struct {
	kind   string // dns, ntp or tcp
	target string // host:port
	qname  string // for dns
}

func (c check) String() string {
	if c.kind == "dns" {
		return fmt.Sprintf("dns %s %s", c.target, c.qname)
	}
	return c.kind + " " + c.target
}

type announce struct {
	prefix      netip.Prefix
	checks      []check
	communities []uint32
	large       [][3]uint32
	prepend     int
	med         int64 // -1 when not set
}

type config struct {
	localAS      uint32
	routerID     netip.Addr
	neighbors    []*neighbor
	announces    []*announce
	drainFile    string
	interval     time.Duration
	timeout      time.Duration
	rise, fall   int
	shutdownWait time.Duration
}

type token struct {
	s      string
	quoted bool
}

// tokenize splits a config file into lines of tokens. Braces are tokens of
// their own, "#" starts a comment, and double quotes protect spaces.
func tokenize(data string) ([][]token, []int, error) {
	var lines [][]token
	var nums []int
	for i, raw := range strings.Split(data, "\n") {
		var toks []token
		for j := 0; j < len(raw); {
			c := raw[j]
			switch {
			case c == ' ' || c == '\t' || c == '\r':
				j++
			case c == '#':
				j = len(raw)
			case c == '{' || c == '}':
				toks = append(toks, token{s: string(c)})
				j++
			case c == '"':
				var sb strings.Builder
				j++
				for {
					if j >= len(raw) {
						return nil, nil, fmt.Errorf("line %d: unterminated quoted string", i+1)
					}
					if raw[j] == '"' {
						j++
						break
					}
					if raw[j] == '\\' && j+1 < len(raw) {
						j++
					}
					sb.WriteByte(raw[j])
					j++
				}
				toks = append(toks, token{s: sb.String(), quoted: true})
			default:
				k := j
				for k < len(raw) && !strings.ContainsRune(" \t\r#{}\"", rune(raw[k])) {
					k++
				}
				toks = append(toks, token{s: raw[j:k]})
				j = k
			}
		}
		if len(toks) > 0 {
			lines = append(lines, toks)
			nums = append(nums, i+1)
		}
	}
	return lines, nums, nil
}

func parseASN(s string) (uint32, error) {
	s = strings.TrimPrefix(strings.ToUpper(s), "AS")
	if hi, lo, ok := strings.Cut(s, "."); ok { // asdot notation
		h, e1 := strconv.ParseUint(hi, 10, 16)
		l, e2 := strconv.ParseUint(lo, 10, 16)
		if e1 != nil || e2 != nil {
			return 0, fmt.Errorf("bad AS number %q", s)
		}
		return uint32(h<<16 | l), nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("bad AS number %q", s)
	}
	return uint32(v), nil
}

func parseUint(s string, max uint64) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v > max {
		return 0, fmt.Errorf("bad number %q", s)
	}
	return v, nil
}

// hostPort accepts "addr", "addr:port" or "[v6addr]:port".
func hostPort(s string, defPort uint16) (string, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil && defPort != 0 {
		return netip.AddrPortFrom(a, defPort).String(), nil
	}
	return "", fmt.Errorf("bad address %q (use an IP address, optionally with :port)", s)
}

func parseConfig(data string) (*config, error) {
	lines, nums, err := tokenize(data)
	if err != nil {
		return nil, err
	}
	cfg := &config{interval: 2 * time.Second, timeout: time.Second, rise: 2, fall: 3}
	var nb *neighbor
	var an *announce
	seen := map[netip.Prefix]bool{}
	for i, t := range lines {
		ln := nums[i]
		fail := func(f string, a ...any) error { return fmt.Errorf("line %d: %s", ln, fmt.Sprintf(f, a...)) }
		args := func(n int) error {
			if len(t)-1 != n {
				return fail("%s takes %d value(s)", t[0].s, n)
			}
			return nil
		}
		key := t[0].s
		if key == "}" {
			if len(t) != 1 || (nb == nil && an == nil) {
				return nil, fail("unexpected }")
			}
			nb, an = nil, nil
			continue
		}
		switch {
		case nb != nil:
			if err := args(1); err != nil {
				return nil, err
			}
			v := t[1].s
			switch key {
			case "remote-as":
				nb.remoteAS, err = parseASN(v)
			case "local-address":
				nb.localAddr, err = netip.ParseAddr(v)
			case "port":
				var p uint64
				p, err = parseUint(v, 65535)
				nb.port = uint16(p)
			case "password":
				nb.password = v
				if len(v) == 0 || len(v) > 80 {
					err = errors.New("password must be 1 to 80 characters")
				}
			case "ttl-security":
				nb.ttlSecurity = v == "yes"
				if v != "yes" && v != "no" {
					err = errors.New("ttl-security takes yes or no")
				}
			case "multihop":
				var m uint64
				m, err = parseUint(v, 255)
				nb.multihop = int(m)
				if m == 0 {
					err = errors.New("multihop must be 1 to 255")
				}
			case "hold-time":
				var h uint64
				h, err = parseUint(v, 65535)
				nb.holdTime = uint16(h)
				if h == 1 || h == 2 {
					err = errors.New("hold-time must be 0 or at least 3")
				}
			case "ipv6-next-hop":
				nb.v6NextHop, err = netip.ParseAddr(v)
			case "description":
				nb.desc = v
			case "accept-default":
				nb.acceptDefault = v == "yes"
				if v != "yes" && v != "no" {
					err = errors.New("accept-default takes yes or no")
				}
			case "default-metric":
				var m uint64
				m, err = parseUint(v, 0xFFFFFFFF)
				nb.defMetric = uint32(m)
			case "default-table":
				var tb uint64
				tb, err = parseUint(v, 0xFFFFFFFF)
				nb.defTable = uint32(tb)
				if err == nil && (tb == 0 || tb == 253 || tb == 255) {
					err = errors.New("tables 0, 253 and 255 are reserved")
				}
			case "default-interface":
				nb.defIface = v
			default:
				return nil, fail("unknown neighbor setting %q", key)
			}
		case an != nil:
			switch key {
			case "check":
				if len(t) < 3 {
					return nil, fail("check needs a type and a target")
				}
				c := check{kind: t[1].s}
				switch c.kind {
				case "dns":
					if len(t) != 4 {
						return nil, fail("check dns takes a target and a query name")
					}
					c.target, err = hostPort(t[2].s, 53)
					c.qname = strings.TrimSuffix(t[3].s, ".")
					if err == nil && (c.qname == "" || len(c.qname) > 253) {
						err = errors.New("bad query name")
					}
				case "ntp":
					if len(t) != 3 {
						return nil, fail("check ntp takes a target")
					}
					c.target, err = hostPort(t[2].s, 123)
				case "tcp":
					if len(t) != 3 {
						return nil, fail("check tcp takes a target with a port")
					}
					c.target, err = hostPort(t[2].s, 0)
				default:
					return nil, fail("unknown check type %q (use dns, ntp or tcp)", c.kind)
				}
				an.checks = append(an.checks, c)
			case "community":
				if err := args(1); err != nil {
					return nil, err
				}
				a, b, ok := strings.Cut(t[1].s, ":")
				x, e1 := parseUint(a, 65535)
				y, e2 := parseUint(b, 65535)
				if !ok || e1 != nil || e2 != nil {
					return nil, fail("bad community %q (use ASN:VALUE)", t[1].s)
				}
				an.communities = append(an.communities, uint32(x<<16|y))
			case "large-community":
				if err := args(1); err != nil {
					return nil, err
				}
				p := strings.Split(t[1].s, ":")
				var lc [3]uint32
				if len(p) != 3 {
					return nil, fail("bad large community %q (use A:B:C)", t[1].s)
				}
				for k := range p {
					v, e := parseUint(p[k], 0xFFFFFFFF)
					if e != nil {
						return nil, fail("bad large community %q", t[1].s)
					}
					lc[k] = uint32(v)
				}
				an.large = append(an.large, lc)
			case "prepend":
				if err := args(1); err != nil {
					return nil, err
				}
				var v uint64
				v, err = parseUint(t[1].s, 10)
				an.prepend = int(v)
			case "med":
				if err := args(1); err != nil {
					return nil, err
				}
				var v uint64
				v, err = parseUint(t[1].s, 0xFFFFFFFF)
				an.med = int64(v)
			default:
				return nil, fail("unknown announce setting %q", key)
			}
		default:
			switch key {
			case "neighbor":
				if len(t) != 3 || t[2].s != "{" {
					return nil, fail("use: neighbor ADDRESS {")
				}
				nb = &neighbor{port: 179}
				if nb.addr, err = netip.ParseAddr(t[1].s); err != nil {
					return nil, fail("bad neighbor address %q", t[1].s)
				}
				nb.addr = nb.addr.Unmap()
				cfg.neighbors = append(cfg.neighbors, nb)
				continue
			case "announce":
				if len(t) != 2 && !(len(t) == 3 && t[2].s == "{") {
					return nil, fail("use: announce PREFIX { ... } or announce PREFIX")
				}
				p, e := netip.ParsePrefix(t[1].s)
				if e != nil {
					return nil, fail("bad prefix %q", t[1].s)
				}
				if p != p.Masked() {
					return nil, fail("prefix %s has host bits set (did you mean %s?)", p, p.Masked())
				}
				if p.Bits() == 0 {
					return nil, fail("refusing to announce a default route")
				}
				if seen[p] {
					return nil, fail("prefix %s is announced twice", p)
				}
				seen[p] = true
				a := &announce{prefix: p, med: -1}
				cfg.announces = append(cfg.announces, a)
				if len(t) == 3 {
					an = a
				}
				continue
			}
			if err := args(1); err != nil {
				return nil, err
			}
			v := t[1].s
			switch key {
			case "local-as":
				cfg.localAS, err = parseASN(v)
			case "router-id":
				cfg.routerID, err = netip.ParseAddr(v)
				if err == nil && (!cfg.routerID.Is4() || cfg.routerID.IsUnspecified()) {
					err = errors.New("router-id must be a non-zero IPv4 address")
				}
			case "drain-file":
				cfg.drainFile = v
			case "check-interval":
				cfg.interval, err = time.ParseDuration(v)
			case "check-timeout":
				cfg.timeout, err = time.ParseDuration(v)
			case "rise":
				var n uint64
				n, err = parseUint(v, 100)
				cfg.rise = int(n)
			case "fall":
				var n uint64
				n, err = parseUint(v, 100)
				cfg.fall = int(n)
			case "shutdown-delay":
				cfg.shutdownWait, err = time.ParseDuration(v)
			default:
				return nil, fail("unknown setting %q", key)
			}
		}
		if err != nil {
			return nil, fail("%s: %v", key, err)
		}
	}
	if nb != nil || an != nil {
		return nil, errors.New("missing } at end of file")
	}
	return cfg, cfg.validate()
}

func (c *config) validate() error {
	switch {
	case c.localAS == 0:
		return errors.New("local-as is required")
	case c.localAS == asTrans:
		return errors.New("local-as 23456 is reserved (AS_TRANS)")
	case !c.routerID.IsValid():
		return errors.New("router-id is required")
	case len(c.neighbors) == 0:
		return errors.New("at least one neighbor is required")
	case len(c.announces) == 0:
		return errors.New("at least one announce is required")
	case c.interval < 100*time.Millisecond || c.timeout <= 0 || c.timeout > c.interval:
		return errors.New("check-timeout must be positive and no longer than check-interval (minimum 100ms)")
	case c.rise < 1 || c.fall < 1:
		return errors.New("rise and fall must be at least 1")
	case c.shutdownWait < 0 || c.shutdownWait > 10*time.Minute:
		return errors.New("shutdown-delay must be between 0 and 10m")
	}
	for _, n := range c.neighbors {
		where := "neighbor " + n.addr.String()
		switch {
		case n.remoteAS == 0:
			return fmt.Errorf("%s: remote-as is required", where)
		case n.localAddr.IsValid() && n.localAddr.Is4() != n.addr.Is4():
			return fmt.Errorf("%s: local-address must be the same address family", where)
		case n.ttlSecurity && n.multihop != 0:
			return fmt.Errorf("%s: ttl-security and multihop cannot be combined", where)
		case n.v6NextHop.IsValid() && !n.addr.Is4():
			return fmt.Errorf("%s: ipv6-next-hop is only for IPv4 sessions", where)
		case n.v6NextHop.IsValid() && (!n.v6NextHop.Is6() || !n.v6NextHop.IsGlobalUnicast() || n.v6NextHop.Is4In6()):
			return fmt.Errorf("%s: ipv6-next-hop must be a global IPv6 address", where)
		}
		if n.holdTime == 0 {
			n.holdTime = defaultHold
		}
		if !n.acceptDefault && (n.defMetric != 0 || n.defTable != 0 || n.defIface != "") {
			return fmt.Errorf("%s: default-metric, default-table and default-interface need accept-default yes", where)
		}
		if n.acceptDefault {
			if n.defMetric == 0 {
				n.defMetric = 20
			}
			if n.defTable == 0 {
				n.defTable = 254 // main
			}
		}
	}
	seen := map[[3]uint32]string{}
	for _, n := range c.neighbors {
		if !n.acceptDefault {
			continue
		}
		fam := uint32(4)
		if n.addr.Is6() {
			fam = 6
		}
		k := [3]uint32{fam, n.defTable, n.defMetric}
		if o, dup := seen[k]; dup {
			return fmt.Errorf("neighbors %s and %s would install default routes in the same table with the same metric; give each its own default-metric", o, n.addr)
		}
		seen[k] = n.addr.String()
	}
	return nil
}

// ---------------------------------------------------------------- routes

// route is what should be announced for one prefix right now.
type route struct {
	a     *announce
	gshut bool // tagged with the GRACEFUL_SHUTDOWN community before withdrawal
}

// routes holds the set of prefixes that should currently be announced.
type routes struct {
	mu   sync.RWMutex
	cur  map[netip.Prefix]route
	subs []chan struct{}
}

func (r *routes) set(m map[netip.Prefix]route) {
	r.mu.Lock()
	r.cur = m
	subs := r.subs
	r.mu.Unlock()
	for _, c := range subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

func (r *routes) snapshot() map[netip.Prefix]route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cur
}

func (r *routes) subscribe() chan struct{} {
	c := make(chan struct{}, 1)
	r.mu.Lock()
	r.subs = append(r.subs, c)
	r.mu.Unlock()
	return c
}

// ---------------------------------------------------------------- health checks

func checkDNS(target, qname string, timeout time.Duration) error {
	c, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	var id [2]byte
	crand.Read(id[:])
	q := []byte{id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(qname, ".") {
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("bad query name %q", qname)
		}
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, 0, 1, 0, 1) // type A, class IN
	if _, err = c.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		if n < 12 || buf[0] != id[0] || buf[1] != id[1] || buf[2]&0x80 == 0 {
			continue
		}
		switch rc := buf[3] & 0xF; rc {
		case 0, 3: // NOERROR or NXDOMAIN: the server is answering
			return nil
		default:
			return fmt.Errorf("answered with rcode %d", rc)
		}
	}
}

func checkNTP(target string, timeout time.Duration) error {
	c, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	var p [48]byte
	p[0] = 4<<3 | 3
	crand.Read(p[40:48])
	if _, err = c.Write(p[:]); err != nil {
		return err
	}
	var r [128]byte
	for {
		n, err := c.Read(r[:])
		if err != nil {
			return err
		}
		if n < 48 || r[0]&7 != 4 || string(r[24:32]) != string(p[40:48]) {
			continue
		}
		if r[0]>>6 == 3 || r[1] == 0 || r[1] > 15 {
			return fmt.Errorf("server reports an unsynchronised clock (leap %d, stratum %d)", r[0]>>6, r[1])
		}
		return nil
	}
}

func checkTCP(target string, timeout time.Duration) error {
	c, err := net.DialTimeout("tcp", target, timeout)
	if err == nil {
		c.Close()
	}
	return err
}

func (c check) run(timeout time.Duration) error {
	switch c.kind {
	case "dns":
		return checkDNS(c.target, c.qname, timeout)
	case "ntp":
		return checkNTP(c.target, timeout)
	default:
		return checkTCP(c.target, timeout)
	}
}

// prefixState tracks the health of one announced prefix.
type prefixState struct {
	a          *announce
	up         bool
	okN, failN int
	lastErr    string
}

type announcer struct {
	cfg      *config
	rt       *routes
	mu       sync.Mutex
	states   []*prefixState
	drainAt  time.Time // when draining started; zero when not draining
	stopping bool
	wake     chan struct{}
}

func newAnnouncer(cfg *config, rt *routes) *announcer {
	an := &announcer{cfg: cfg, rt: rt, wake: make(chan struct{}, 1)}
	for _, a := range cfg.announces {
		an.states = append(an.states, &prefixState{a: a, up: len(a.checks) == 0})
	}
	return an
}

func (an *announcer) stop() {
	an.mu.Lock()
	an.stopping = true
	an.mu.Unlock()
	select {
	case an.wake <- struct{}{}:
	default:
	}
}

func (an *announcer) run() {
	t := time.NewTicker(an.cfg.interval)
	defer t.Stop()
	an.tick()
	for {
		select {
		case <-t.C:
		case <-an.wake:
		}
		an.tick()
	}
}

func (an *announcer) tick() {
	cfg := an.cfg
	var wg sync.WaitGroup
	results := make([]error, len(an.states))
	for i, st := range an.states {
		if len(st.a.checks) == 0 {
			continue
		}
		wg.Add(1)
		go func(i int, st *prefixState) {
			defer wg.Done()
			for _, c := range st.a.checks {
				if err := c.run(cfg.timeout); err != nil {
					results[i] = fmt.Errorf("%s: %v", c, err)
					return
				}
			}
		}(i, st)
	}
	wg.Wait()

	an.mu.Lock()
	defer an.mu.Unlock()
	draining := an.stopping
	if !draining && cfg.drainFile != "" {
		if _, err := os.Stat(cfg.drainFile); err == nil {
			draining = true
		}
	}
	now := time.Now()
	switch {
	case draining && an.drainAt.IsZero():
		an.drainAt = now
		log.Printf("draining: withdrawing all prefixes (after %v with the graceful-shutdown community)", cfg.shutdownWait)
	case !draining && !an.drainAt.IsZero():
		an.drainAt = time.Time{}
		log.Printf("drain ended: announcing healthy prefixes again")
	}

	want := map[netip.Prefix]route{}
	for i, st := range an.states {
		if len(st.a.checks) > 0 {
			if err := results[i]; err != nil {
				st.okN, st.failN, st.lastErr = 0, st.failN+1, err.Error()
				if st.up && st.failN >= cfg.fall {
					st.up = false
					log.Printf("%s down: %s", st.a.prefix, st.lastErr)
				}
			} else {
				st.okN, st.failN, st.lastErr = st.okN+1, 0, ""
				if !st.up && st.okN >= cfg.rise {
					st.up = true
					log.Printf("%s healthy", st.a.prefix)
				}
			}
		}
		if !st.up {
			continue
		}
		if an.drainAt.IsZero() {
			want[st.a.prefix] = route{a: st.a}
		} else if now.Sub(an.drainAt) < cfg.shutdownWait {
			want[st.a.prefix] = route{a: st.a, gshut: true}
		}
	}
	an.rt.set(want)
}

func (an *announcer) status() []string {
	an.mu.Lock()
	defer an.mu.Unlock()
	var out []string
	for _, st := range an.states {
		s := "down"
		if st.up {
			s = "up"
		}
		if len(st.a.checks) == 0 {
			s = "static"
		}
		line := fmt.Sprintf("prefix %s: %s", st.a.prefix, s)
		if st.lastErr != "" {
			line += " (last check: " + st.lastErr + ")"
		}
		out = append(out, line)
	}
	if !an.drainAt.IsZero() {
		out = append(out, "draining since "+an.drainAt.Format(time.RFC3339))
	}
	return out
}

// ---------------------------------------------------------------- wire

// bgpError is a protocol error that ends a session with a NOTIFICATION.
type bgpError struct {
	code, sub byte
	data      []byte
	why       string
}

func (e *bgpError) Error() string {
	return fmt.Sprintf("%s (notification %d/%d)", e.why, e.code, e.sub)
}

func newMsg(typ byte, body []byte) []byte {
	m := make([]byte, headerLen, headerLen+len(body))
	for i := 0; i < 16; i++ {
		m[i] = 0xFF
	}
	binary.BigEndian.PutUint16(m[16:], uint16(headerLen+len(body)))
	m[18] = typ
	return append(m, body...)
}

// readMsg reads one message and checks its header.
func readMsg(r io.Reader) (byte, []byte, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	for i := 0; i < 16; i++ {
		if h[i] != 0xFF {
			return 0, nil, &bgpError{code: 1, sub: 1, why: "bad message marker"}
		}
	}
	ln := int(binary.BigEndian.Uint16(h[16:]))
	typ := h[18]
	bad := &bgpError{code: 1, sub: 2, data: h[16:18], why: fmt.Sprintf("bad message length %d", ln)}
	if ln < headerLen || ln > maxMsgLen {
		return 0, nil, bad
	}
	switch typ {
	case msgOpen:
		if ln < 29 {
			return 0, nil, bad
		}
	case msgUpdate:
		if ln < 23 {
			return 0, nil, bad
		}
	case msgNotification:
		if ln < 21 {
			return 0, nil, bad
		}
	case msgKeepalive:
		if ln != headerLen {
			return 0, nil, bad
		}
	case msgRouteRefresh:
		if ln != 23 {
			return 0, nil, bad
		}
	default:
		return 0, nil, &bgpError{code: 1, sub: 3, data: []byte{typ}, why: fmt.Sprintf("unknown message type %d", typ)}
	}
	body := make([]byte, ln-headerLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return typ, body, nil
}

type family struct{ afi, safi uint16 }

var (
	famV4 = family{afiIPv4, safiUnicast}
	famV6 = family{afiIPv6, safiUnicast}
)

func familyOf(p netip.Prefix) family {
	if p.Addr().Is4() {
		return famV4
	}
	return famV6
}

func buildOpen(localAS uint32, hold uint16, id netip.Addr, fams []family) []byte {
	as2 := uint16(localAS)
	if localAS > 65535 {
		as2 = asTrans
	}
	var caps []byte
	for _, f := range fams {
		caps = append(caps, capMP, 4, byte(f.afi>>8), byte(f.afi), 0, byte(f.safi))
	}
	caps = append(caps, capRouteRefresh, 0)
	caps = append(caps, capAS4, 4)
	caps = binary.BigEndian.AppendUint32(caps, localAS)
	b := []byte{4}
	b = binary.BigEndian.AppendUint16(b, as2)
	b = binary.BigEndian.AppendUint16(b, hold)
	b = append(b, id.AsSlice()...)
	b = append(b, byte(len(caps)+2), 2, byte(len(caps)))
	return newMsg(msgOpen, append(b, caps...))
}

type peerOpen struct {
	as      uint32
	hold    uint16
	id      [4]byte
	as4     bool
	mp      map[family]bool
	anyCaps bool
}

func parseOpen(b []byte) (*peerOpen, error) {
	if b[0] != 4 {
		return nil, &bgpError{code: 2, sub: 1, data: []byte{0, 4}, why: fmt.Sprintf("peer speaks BGP version %d", b[0])}
	}
	p := &peerOpen{as: uint32(binary.BigEndian.Uint16(b[1:])), hold: binary.BigEndian.Uint16(b[3:]), mp: map[family]bool{}}
	copy(p.id[:], b[5:9])
	optLen := int(b[9])
	opts := b[10:]
	ext := false
	if optLen == 255 && len(opts) >= 3 && opts[0] == 255 { // extended optional parameters (RFC 9072)
		optLen = int(binary.BigEndian.Uint16(opts[1:]))
		opts = opts[3:]
		ext = true
	}
	malformed := &bgpError{code: 2, sub: 0, why: "malformed OPEN optional parameters"}
	if len(opts) != optLen {
		return nil, malformed
	}
	for len(opts) > 0 {
		hl := 2
		if ext {
			hl = 3
		}
		if len(opts) < hl {
			return nil, malformed
		}
		typ := opts[0]
		pl := int(opts[1])
		if ext {
			pl = int(binary.BigEndian.Uint16(opts[1:]))
		}
		if len(opts) < hl+pl {
			return nil, malformed
		}
		val := opts[hl : hl+pl]
		opts = opts[hl+pl:]
		if typ != 2 {
			return nil, &bgpError{code: 2, sub: 4, why: fmt.Sprintf("unsupported optional parameter %d", typ)}
		}
		for len(val) > 0 {
			if len(val) < 2 || len(val) < 2+int(val[1]) {
				return nil, malformed
			}
			code, cv := val[0], val[2:2+int(val[1])]
			val = val[2+int(val[1]):]
			p.anyCaps = true
			switch {
			case code == capMP && len(cv) == 4:
				p.mp[family{binary.BigEndian.Uint16(cv), uint16(cv[3])}] = true
			case code == capAS4 && len(cv) == 4:
				p.as4 = true
				p.as = binary.BigEndian.Uint32(cv)
			}
		}
	}
	if p.hold == 1 || p.hold == 2 {
		return nil, &bgpError{code: 2, sub: 6, why: fmt.Sprintf("unacceptable hold time %d", p.hold)}
	}
	if p.id == [4]byte{} {
		return nil, &bgpError{code: 2, sub: 3, why: "peer BGP identifier is 0.0.0.0"}
	}
	return p, nil
}

func appendAttr(b []byte, flags, typ byte, val []byte) []byte {
	if len(val) > 255 {
		b = append(b, flags|flagExtLen, typ)
		b = binary.BigEndian.AppendUint16(b, uint16(len(val)))
	} else {
		b = append(b, flags, typ, byte(len(val)))
	}
	return append(b, val...)
}

func appendNLRI(b []byte, p netip.Prefix) []byte {
	bits := p.Bits()
	return append(append(b, byte(bits)), p.Addr().AsSlice()[:(bits+7)/8]...)
}

// ---------------------------------------------------------------- session

type session struct {
	cfg  *config
	n    *neighbor
	rt   *routes
	kick chan struct{}
	stop chan struct{}
	done chan struct{}

	mu      sync.Mutex
	state   string
	since   time.Time
	lastErr string
	nAdv    int
	nIgn    uint64
	defGW   netip.Addr // default route currently installed from this neighbor
}

func (s *session) setState(st string) {
	s.mu.Lock()
	if s.state != st {
		s.state, s.since = st, time.Now()
	}
	s.mu.Unlock()
}

func (s *session) status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := fmt.Sprintf("neighbor %s: %s for %v, %d prefixes announced, %d updates ignored",
		s.n, s.state, time.Since(s.since).Round(time.Second), s.nAdv, s.nIgn)
	if s.defGW.IsValid() {
		line += fmt.Sprintf(", default route via %s installed", s.defGW)
	}
	if s.lastErr != "" && s.state != "established" {
		line += ", last error: " + s.lastErr
	}
	return line
}

func (s *session) run() {
	defer close(s.done)
	backoff := 5 * time.Second
	for {
		s.setState("connecting")
		start := time.Now()
		err := s.connect()
		select {
		case <-s.stop:
			s.setState("stopped")
			return
		default:
		}
		if err != nil {
			s.mu.Lock()
			s.lastErr = err.Error()
			s.mu.Unlock()
			log.Printf("neighbor %s: %v", s.n, err)
		}
		if time.Since(start) > time.Minute {
			backoff = 5 * time.Second
		}
		s.setState("idle")
		wait := backoff + time.Duration(rand.Int64N(int64(backoff/4)+1))
		select {
		case <-s.stop:
			s.setState("stopped")
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, 2*time.Minute)
	}
}

// sockopts sets TCP-MD5 and TTL handling before the connection is made.
func (s *session) sockopts(network, address string, rc syscall.RawConn) error {
	n := s.n
	ttl := 1
	if n.remoteAS == s.cfg.localAS {
		ttl = 255
	}
	if n.multihop > 0 {
		ttl = n.multihop
	}
	if n.ttlSecurity {
		ttl = 255
	}
	var serr error
	err := rc.Control(func(fd uintptr) {
		if n.password != "" {
			if serr = setMD5(int(fd), n.addr, n.password); serr != nil {
				serr = fmt.Errorf("setting TCP-MD5 password: %w", serr)
				return
			}
		}
		if n.addr.Is4() {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
			if serr == nil && n.ttlSecurity {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMinTTL, 254)
			}
		} else {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
			if serr == nil && n.ttlSecurity {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MinHopCount, 254)
			}
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// setMD5 installs an RFC 2385 TCP-MD5 key for the peer on a Linux socket.
func setMD5(fd int, peer netip.Addr, key string) error {
	var sig [216]byte // struct tcp_md5sig
	if peer.Is4() {
		binary.NativeEndian.PutUint16(sig[0:], syscall.AF_INET)
		a := peer.As4()
		copy(sig[4:], a[:])
	} else {
		binary.NativeEndian.PutUint16(sig[0:], syscall.AF_INET6)
		a := peer.As16()
		copy(sig[8:], a[:])
	}
	binary.NativeEndian.PutUint16(sig[130:], uint16(len(key)))
	copy(sig[136:], key)
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.IPPROTO_TCP, tcpMD5Sig,
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), 0)
	if e != 0 {
		return e
	}
	return nil
}

type conn struct {
	c  net.Conn
	mu sync.Mutex
}

func (c *conn) write(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.c.SetWriteDeadline(time.Now().Add(writeWait))
	_, err := c.c.Write(b)
	return err
}

func (c *conn) notify(code, sub byte, data []byte) {
	c.write(newMsg(msgNotification, append([]byte{code, sub}, data...)))
}

func shutdownData(msg string) []byte {
	return append([]byte{byte(len(msg))}, msg...)
}

func (s *session) connect() error {
	n := s.n
	d := net.Dialer{Timeout: 10 * time.Second, Control: s.sockopts}
	if n.localAddr.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: n.localAddr.AsSlice()}
	}
	raw, err := d.Dial("tcp", netip.AddrPortFrom(n.addr, n.port).String())
	if err != nil {
		return err
	}
	c := &conn{c: raw}
	defer raw.Close()
	local, _ := netip.ParseAddrPort(raw.LocalAddr().String())
	localIP := local.Addr().Unmap()

	fams := []family{famV6}
	if n.addr.Is4() {
		fams = []family{famV4}
		if n.v6NextHop.IsValid() {
			fams = append(fams, famV6)
		}
	}
	s.setState("open sent")
	if err := c.write(buildOpen(s.cfg.localAS, n.holdTime, s.cfg.routerID, fams)); err != nil {
		return err
	}
	fail := func(err error) error {
		var be *bgpError
		if errors.As(err, &be) {
			c.notify(be.code, be.sub, be.data)
		}
		return err
	}

	raw.SetReadDeadline(time.Now().Add(4 * time.Minute))
	typ, body, err := readMsg(raw)
	if err != nil {
		return fail(err)
	}
	if typ == msgNotification {
		return describeNotification(body)
	}
	if typ != msgOpen {
		return fail(&bgpError{code: 5, sub: 1, why: fmt.Sprintf("expected OPEN, got message type %d", typ)})
	}
	po, err := parseOpen(body)
	if err != nil {
		return fail(err)
	}
	if po.as != n.remoteAS {
		return fail(&bgpError{code: 2, sub: 2, why: fmt.Sprintf("peer is AS%d, expected AS%d", po.as, n.remoteAS)})
	}
	if n.remoteAS == s.cfg.localAS && po.id == s.cfg.routerID.As4() {
		return fail(&bgpError{code: 2, sub: 3, why: "peer uses our router-id"})
	}
	if !po.as4 && s.cfg.localAS > 65535 {
		return fail(&bgpError{code: 2, sub: 7, why: "peer does not support 4-byte AS numbers"})
	}
	usable := map[family]bool{}
	for _, f := range fams {
		if po.mp[f] || (f == famV4 && n.addr.Is4() && len(po.mp) == 0) {
			usable[f] = true
		}
	}
	if len(usable) == 0 {
		return fail(&bgpError{code: 2, sub: 7, why: "peer supports none of our address families"})
	}
	hold := min(n.holdTime, po.hold)

	if err := c.write(newMsg(msgKeepalive, nil)); err != nil {
		return err
	}
	s.setState("open confirm")
	for {
		typ, body, err = readMsg(raw)
		if err != nil {
			return fail(err)
		}
		if typ == msgNotification {
			return describeNotification(body)
		}
		if typ == msgKeepalive {
			break
		}
		return fail(&bgpError{code: 5, sub: 2, why: fmt.Sprintf("unexpected message type %d in OpenConfirm", typ)})
	}

	s.setState("established")
	fl := make([]string, 0, len(usable))
	for f := range usable {
		fl = append(fl, map[family]string{famV4: "IPv4", famV6: "IPv6"}[f])
	}
	sort.Strings(fl)
	log.Printf("neighbor %s: established (AS%d, hold %ds, %s)", n, po.as, hold, strings.Join(fl, "+"))
	return s.established(c, raw, localIP, po, usable, hold)
}

func describeNotification(b []byte) error {
	msg := fmt.Sprintf("peer sent notification %d/%d", b[0], b[1])
	// Administrative shutdown and reset can carry a reason (RFC 8203).
	if b[0] == 6 && (b[1] == 2 || b[1] == 4) && len(b) > 3 && int(b[2]) <= len(b)-3 {
		msg += fmt.Sprintf(": %q", strings.ToValidUTF8(string(b[3:3+int(b[2])]), "?"))
	}
	return errors.New(msg)
}

func (s *session) established(c *conn, raw net.Conn, localIP netip.Addr, po *peerOpen, usable map[family]bool, hold uint16) error {
	n := s.n
	ebgp := n.remoteAS != s.cfg.localAS
	sent := map[netip.Prefix]string{}
	defer func() {
		s.mu.Lock()
		s.nAdv = 0
		s.mu.Unlock()
	}()

	refresh := make(chan family, 4)
	readErr := make(chan error, 1)
	readerDone := make(chan struct{})
	defer func() {
		// Stop the reader before removing the default route, so a late
		// UPDATE cannot put it back.
		raw.Close()
		<-readerDone
		s.setDefault(netip.Addr{})
	}()
	go func() {
		defer close(readerDone)
		for {
			if hold > 0 {
				raw.SetReadDeadline(time.Now().Add(time.Duration(hold) * time.Second))
			} else {
				raw.SetReadDeadline(time.Time{})
			}
			typ, body, err := readMsg(raw)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					err = &bgpError{code: 4, sub: 0, why: "hold timer expired"}
				}
				readErr <- err
				return
			}
			switch typ {
			case msgKeepalive:
			case msgUpdate:
				// Routes from peers are never used, with one optional
				// exception: a default route, when accept-default is on.
				// Everything else is dropped unread.
				s.mu.Lock()
				s.nIgn++
				s.mu.Unlock()
				if n.acceptDefault {
					s.handleDefault(body)
				}
			case msgNotification:
				readErr <- describeNotification(body)
				return
			case msgRouteRefresh:
				select {
				case refresh <- family{binary.BigEndian.Uint16(body), uint16(body[3])}:
				default:
				}
			default:
				readErr <- &bgpError{code: 5, sub: 3, why: fmt.Sprintf("unexpected message type %d while established", typ)}
				return
			}
		}
	}()

	nextHop := func(f family) (netip.Addr, error) {
		if f == famV4 {
			if !localIP.Is4() {
				return netip.Addr{}, errors.New("no IPv4 next hop")
			}
			return localIP, nil
		}
		if n.v6NextHop.IsValid() {
			return n.v6NextHop, nil
		}
		if !localIP.Is6() || !localIP.IsGlobalUnicast() || localIP.IsLinkLocalUnicast() {
			return netip.Addr{}, fmt.Errorf("local address %s is not a global IPv6 address", localIP)
		}
		return localIP, nil
	}

	asPath := func(a *announce) []byte {
		if !ebgp {
			return nil
		}
		k := 1 + a.prepend
		v := []byte{2, byte(k)} // AS_SEQUENCE
		for i := 0; i < k; i++ {
			if po.as4 {
				v = binary.BigEndian.AppendUint32(v, s.cfg.localAS)
			} else {
				v = binary.BigEndian.AppendUint16(v, uint16(s.cfg.localAS))
			}
		}
		return v
	}

	announceMsg := func(p netip.Prefix, r route, nh netip.Addr) []byte {
		a := r.a
		var attrs []byte
		attrs = appendAttr(attrs, flagTransitive, attrOrigin, []byte{0})
		attrs = appendAttr(attrs, flagTransitive, attrASPath, asPath(a))
		if p.Addr().Is4() {
			attrs = appendAttr(attrs, flagTransitive, attrNextHop, nh.AsSlice())
		}
		if a.med >= 0 {
			attrs = appendAttr(attrs, flagOptional, attrMED, binary.BigEndian.AppendUint32(nil, uint32(a.med)))
		}
		if !ebgp {
			attrs = appendAttr(attrs, flagTransitive, attrLocalPref, binary.BigEndian.AppendUint32(nil, 100))
		}
		comms := append([]uint32{}, a.communities...)
		if r.gshut {
			comms = append(comms, gracefulShutdown)
		}
		if len(comms) > 0 {
			var v []byte
			for _, c := range comms {
				v = binary.BigEndian.AppendUint32(v, c)
			}
			attrs = appendAttr(attrs, flagOptional|flagTransitive, attrCommunity, v)
		}
		if len(a.large) > 0 {
			var v []byte
			for _, lc := range a.large {
				v = binary.BigEndian.AppendUint32(v, lc[0])
				v = binary.BigEndian.AppendUint32(v, lc[1])
				v = binary.BigEndian.AppendUint32(v, lc[2])
			}
			attrs = appendAttr(attrs, flagOptional|flagTransitive, attrLargeComm, v)
		}
		var nlri []byte
		if p.Addr().Is4() {
			nlri = appendNLRI(nil, p)
		} else {
			v := []byte{0, afiIPv6, safiUnicast, 16}
			v = append(v, nh.AsSlice()...)
			v = appendNLRI(append(v, 0), p)
			attrs = appendAttr(attrs, flagOptional, attrMPReach, v)
		}
		b := []byte{0, 0}
		b = binary.BigEndian.AppendUint16(b, uint16(len(attrs)))
		b = append(append(b, attrs...), nlri...)
		return newMsg(msgUpdate, b)
	}

	withdrawMsg := func(p netip.Prefix) []byte {
		if p.Addr().Is4() {
			w := appendNLRI(nil, p)
			b := binary.BigEndian.AppendUint16(nil, uint16(len(w)))
			b = append(b, w...)
			return newMsg(msgUpdate, append(b, 0, 0))
		}
		attr := appendAttr(nil, flagOptional, attrMPUnreach, appendNLRI([]byte{0, afiIPv6, safiUnicast}, p))
		b := []byte{0, 0}
		b = binary.BigEndian.AppendUint16(b, uint16(len(attr)))
		return newMsg(msgUpdate, append(b, attr...))
	}

	reconcile := func() error {
		want := s.rt.snapshot()
		var ps []netip.Prefix
		for p := range want {
			ps = append(ps, p)
		}
		sort.Slice(ps, func(i, j int) bool { return ps[i].Addr().Less(ps[j].Addr()) })
		for _, p := range ps {
			f := familyOf(p)
			if !usable[f] {
				continue
			}
			r := want[p]
			key := fmt.Sprintf("%v", r.gshut)
			if sent[p] == key {
				continue
			}
			nh, err := nextHop(f)
			if err != nil {
				log.Printf("neighbor %s: cannot announce %s: %v", n, p, err)
				continue
			}
			if err := c.write(announceMsg(p, r, nh)); err != nil {
				return err
			}
			if _, was := sent[p]; !was {
				log.Printf("neighbor %s: announced %s", n, p)
			}
			sent[p] = key
		}
		for p := range sent {
			if _, ok := want[p]; ok {
				continue
			}
			if err := c.write(withdrawMsg(p)); err != nil {
				return err
			}
			delete(sent, p)
			log.Printf("neighbor %s: withdrew %s", n, p)
		}
		s.mu.Lock()
		s.nAdv = len(sent)
		s.mu.Unlock()
		return nil
	}

	var ka <-chan time.Time
	if hold > 0 {
		t := time.NewTicker(time.Duration(hold) * time.Second / 3)
		defer t.Stop()
		ka = t.C
	}
	if err := reconcile(); err != nil {
		return err
	}
	for {
		select {
		case <-ka:
			if err := c.write(newMsg(msgKeepalive, nil)); err != nil {
				return err
			}
		case <-s.kick:
			if err := reconcile(); err != nil {
				return err
			}
		case f := <-refresh:
			for p := range sent {
				if familyOf(p) == f {
					delete(sent, p)
				}
			}
			if err := reconcile(); err != nil {
				return err
			}
		case err := <-readErr:
			var be *bgpError
			if errors.As(err, &be) {
				c.notify(be.code, be.sub, be.data)
			}
			return err
		case <-s.stop:
			c.notify(6, 2, shutdownData("Sancak is shutting down"))
			log.Printf("neighbor %s: closed (shutting down)", n)
			return nil
		}
	}
}

// ---------------------------------------------------------------- default route

// defaultInUpdate looks through an UPDATE for a default route of the
// session's own address family and nothing else. It returns whether the
// default was announced or withdrawn, and the next hop it came with.
// Every length is checked; a malformed message is reported as an error.
func defaultInUpdate(b []byte, v4 bool) (announced, withdrawn bool, nh netip.Addr, err error) {
	bad := errors.New("malformed UPDATE")
	hasDefault := func(p []byte, maxBits int) (bool, error) {
		found := false
		for len(p) > 0 {
			bits := int(p[0])
			n := (bits + 7) / 8
			if bits > maxBits || len(p) < 1+n {
				return false, bad
			}
			if bits == 0 {
				found = true
			}
			p = p[1+n:]
		}
		return found, nil
	}
	if len(b) < 4 {
		return false, false, nh, bad
	}
	wl := int(binary.BigEndian.Uint16(b))
	if len(b) < 4+wl {
		return false, false, nh, bad
	}
	if v4 {
		if withdrawn, err = hasDefault(b[2:2+wl], 32); err != nil {
			return false, false, nh, err
		}
	}
	al := int(binary.BigEndian.Uint16(b[2+wl:]))
	if len(b) < 4+wl+al {
		return false, false, nh, bad
	}
	attrs, nlri := b[4+wl:4+wl+al], b[4+wl+al:]
	var nh4, nh6 netip.Addr
	for len(attrs) > 0 {
		if len(attrs) < 3 {
			return false, false, nh, bad
		}
		flags, typ := attrs[0], attrs[1]
		hl, ln := 3, int(attrs[2])
		if flags&flagExtLen != 0 {
			if len(attrs) < 4 {
				return false, false, nh, bad
			}
			hl, ln = 4, int(binary.BigEndian.Uint16(attrs[2:]))
		}
		if len(attrs) < hl+ln {
			return false, false, nh, bad
		}
		v := attrs[hl : hl+ln]
		attrs = attrs[hl+ln:]
		switch {
		case typ == attrNextHop && v4:
			if ln != 4 {
				return false, false, nh, bad
			}
			nh4 = netip.AddrFrom4([4]byte(v))
		case typ == attrMPReach && !v4:
			if ln < 5 || binary.BigEndian.Uint16(v) != afiIPv6 || v[2] != safiUnicast {
				continue
			}
			nhl := int(v[3])
			if (nhl != 16 && nhl != 32) || ln < 5+nhl {
				return false, false, nh, bad
			}
			nh6 = netip.AddrFrom16([16]byte(v[4:20]))
			var found bool
			if found, err = hasDefault(v[5+nhl:], 128); err != nil {
				return false, false, nh, err
			}
			announced = announced || found
		case typ == attrMPUnreach && !v4:
			if ln < 3 || binary.BigEndian.Uint16(v) != afiIPv6 || v[2] != safiUnicast {
				continue
			}
			var found bool
			if found, err = hasDefault(v[3:], 128); err != nil {
				return false, false, nh, err
			}
			withdrawn = withdrawn || found
		}
	}
	if v4 {
		if announced, err = hasDefault(nlri, 32); err != nil {
			return false, false, nh, err
		}
		nh = nh4
	} else {
		nh = nh6
	}
	if announced && !nh.IsValid() {
		return false, false, nh, bad
	}
	return announced, withdrawn, nh, nil
}

// handleDefault acts on an UPDATE from a neighbor with accept-default on.
// The default route is installed only if its next hop is the neighbor
// itself, so a peer cannot send traffic somewhere else.
func (s *session) handleDefault(b []byte) {
	n := s.n
	ann, wd, nh, err := defaultInUpdate(b, n.addr.Is4())
	switch {
	case err != nil:
		log.Printf("neighbor %s: %v; removing its default route to be safe", n, err)
		s.setDefault(netip.Addr{})
	case ann && nh.Unmap() != n.addr:
		log.Printf("neighbor %s: refused a default route with next hop %s (only %s is accepted)", n, nh, n.addr)
		s.setDefault(netip.Addr{})
	case ann:
		s.setDefault(n.addr)
	case wd:
		s.setDefault(netip.Addr{})
	}
}

// setDefault installs (gw valid) or removes (gw invalid) this neighbor's
// default route in the kernel.
func (s *session) setDefault(gw netip.Addr) {
	s.mu.Lock()
	cur := s.defGW
	s.mu.Unlock()
	if cur == gw {
		return
	}
	n := s.n
	r := kernelRoute{v4: n.addr.Is4(), gw: gw, metric: n.defMetric, table: n.defTable}
	if cur.IsValid() {
		if err := netlinkDo(r.msg(rtmDelRoute, 0)); err != nil && !errors.Is(err, syscall.ESRCH) {
			log.Printf("neighbor %s: removing default route: %v", n, err)
		} else {
			log.Printf("neighbor %s: default route via %s removed", n, cur)
		}
	}
	if gw.IsValid() {
		if n.defIface != "" {
			ifc, err := net.InterfaceByName(n.defIface)
			if err != nil {
				log.Printf("neighbor %s: cannot install default route: %v", n, err)
				gw = netip.Addr{}
			} else {
				r.oif = ifc.Index
			}
		}
		if gw.IsValid() {
			// EXCL: never replace a route Sancak did not create.
			if err := netlinkDo(r.msg(rtmNewRoute, nlmFCreate|nlmFExcl)); err != nil {
				if errors.Is(err, syscall.EEXIST) {
					err = fmt.Errorf("another route already uses table %d metric %d; choose a different default-metric", n.defTable, n.defMetric)
				}
				log.Printf("neighbor %s: cannot install default route: %v", n, err)
				gw = netip.Addr{}
			} else {
				log.Printf("neighbor %s: default route via %s installed (table %d, metric %d)", n, gw, n.defTable, n.defMetric)
			}
		}
	}
	s.mu.Lock()
	s.defGW = gw
	s.mu.Unlock()
}

// removeStaleDefault deletes a default route left behind by an earlier run
// that did not exit cleanly. It only matches routes Sancak installs.
func removeStaleDefault(n *neighbor) {
	r := kernelRoute{v4: n.addr.Is4(), metric: n.defMetric, table: n.defTable}
	if err := netlinkDo(r.msg(rtmDelRoute, 0)); err == nil {
		log.Printf("neighbor %s: removed a default route left by an earlier run", n)
	}
}

const (
	rtmNewRoute = 24
	rtmDelRoute = 25
	nlmFRequest = 0x1
	nlmFAck     = 0x4
	nlmFExcl    = 0x200
	nlmFCreate  = 0x400
	nlmsgError  = 2
	rtaOIF      = 4
	rtaGateway  = 5
	rtaPriority = 6
	rtaTable    = 15
	rtprotBGP   = 186
	rtnUnicast  = 1
	rtnhFOnlink = 4
)

type kernelRoute struct {
	v4     bool
	gw     netip.Addr
	metric uint32
	table  uint32
	oif    int
}

func rtattr(b []byte, typ uint16, val []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(val)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// msg builds an rtnetlink request for the default route.
func (k kernelRoute) msg(typ uint16, flags uint16) []byte {
	fam := byte(syscall.AF_INET6)
	if k.v4 {
		fam = syscall.AF_INET
	}
	tb := byte(0) // RT_TABLE_UNSPEC: the table comes from RTA_TABLE
	if k.table < 256 {
		tb = byte(k.table)
	}
	body := []byte{fam, 0, 0, 0, tb, rtprotBGP, 0, rtnUnicast}
	rflags := uint32(0)
	if k.oif > 0 {
		rflags |= rtnhFOnlink
	}
	body = binary.NativeEndian.AppendUint32(body, rflags)
	body = rtattr(body, rtaTable, binary.NativeEndian.AppendUint32(nil, k.table))
	body = rtattr(body, rtaPriority, binary.NativeEndian.AppendUint32(nil, k.metric))
	if k.gw.IsValid() {
		body = rtattr(body, rtaGateway, k.gw.AsSlice())
	}
	if k.oif > 0 {
		body = rtattr(body, rtaOIF, binary.NativeEndian.AppendUint32(nil, uint32(k.oif)))
	}
	h := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	h = binary.NativeEndian.AppendUint16(h, typ)
	h = binary.NativeEndian.AppendUint16(h, flags|nlmFRequest|nlmFAck)
	h = binary.NativeEndian.AppendUint32(h, 1)
	h = binary.NativeEndian.AppendUint32(h, 0)
	return append(h, body...)
}

// netlinkDo sends one rtnetlink request and waits for the kernel's answer.
func netlinkDo(req []byte) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	tv := syscall.Timeval{Sec: 2}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < 20 || binary.NativeEndian.Uint16(buf[4:]) != nlmsgError {
		return errors.New("unexpected netlink reply")
	}
	if e := int32(binary.NativeEndian.Uint32(buf[16:])); e != 0 {
		return syscall.Errno(-e)
	}
	return nil
}

// ---------------------------------------------------------------- main

func loadConfig(path string) (*config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := parseConfig(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, n := range cfg.neighbors {
		if n.password != "" {
			if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
				log.Printf("warning: %s contains BGP passwords and can be read by other users (chmod 600 it)", path)
			}
			break
		}
	}
	return cfg, nil
}

func main() {
	path := flag.String("config", "/etc/sancak/sancak.conf", "configuration file")
	check := flag.Bool("check", false, "check the configuration and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("sancak", version)
		return
	}
	log.SetFlags(0)

	cfg, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		w := bufio.NewWriter(os.Stdout)
		fmt.Fprintf(w, "configuration ok: AS%d, router-id %s, %d neighbors, %d prefixes\n", cfg.localAS, cfg.routerID, len(cfg.neighbors), len(cfg.announces))
		for _, n := range cfg.neighbors {
			extra := ""
			if n.acceptDefault {
				extra = fmt.Sprintf(", accepts a default route (table %d, metric %d)", n.defTable, n.defMetric)
			}
			if n.password != "" {
				extra += ", TCP-MD5"
			}
			if n.ttlSecurity {
				extra += ", TTL security"
			}
			fmt.Fprintf(w, "  neighbor %s AS%d%s\n", n, n.remoteAS, extra)
		}
		for _, a := range cfg.announces {
			cs := "no health check, always announced"
			if len(a.checks) > 0 {
				var l []string
				for _, c := range a.checks {
					l = append(l, c.String())
				}
				cs = strings.Join(l, ", ")
			}
			fmt.Fprintf(w, "  %s: %s\n", a.prefix, cs)
		}
		w.Flush()
		return
	}

	rt := &routes{cur: map[netip.Prefix]route{}}
	an := newAnnouncer(cfg, rt)
	var sessions []*session
	for _, n := range cfg.neighbors {
		s := &session{cfg: cfg, n: n, rt: rt, kick: rt.subscribe(), stop: make(chan struct{}), done: make(chan struct{}), since: time.Now()}
		sessions = append(sessions, s)
	}
	for _, n := range cfg.neighbors {
		if n.acceptDefault {
			removeStaleDefault(n)
		}
	}
	go an.run()
	for _, s := range sessions {
		go s.run()
	}
	log.Printf("sancak %s: AS%d, router-id %s, %d neighbors, %d prefixes", version, cfg.localAS, cfg.routerID, len(cfg.neighbors), len(cfg.announces))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1, syscall.SIGINT, syscall.SIGTERM)
	for g := range sig {
		if g == syscall.SIGUSR1 {
			for _, s := range sessions {
				log.Print(s.status())
			}
			for _, l := range an.status() {
				log.Print(l)
			}
			continue
		}
		log.Printf("%v: shutting down", g)
		an.stop()
		if cfg.shutdownWait > 0 {
			log.Printf("announcing with the graceful-shutdown community for %v before closing", cfg.shutdownWait)
			time.Sleep(cfg.shutdownWait)
		}
		for _, s := range sessions {
			close(s.stop)
		}
		deadline := time.After(3 * time.Second)
		for _, s := range sessions {
			select {
			case <-s.done:
			case <-deadline:
			}
		}
		return
	}
}
