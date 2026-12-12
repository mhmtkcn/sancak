package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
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

	// A default route from this neighbor is installed in the kernel unless
	// accept-default is turned off. Nothing else is ever accepted.
	acceptDefault bool
	defMetric     uint32
	defTable      uint32
	defIface      string

	// TCP-AO (RFC 5925) instead of TCP-MD5. Needs Linux 6.7 or later.
	aoKey     string
	aoAlg     string // hmac-sha1, aes-128-cmac or hmac-sha256
	aoSendID  uint8
	aoRecvID  uint8
	aoRecvSet bool

	// BFD (RFC 5880). Single-hop for directly connected eBGP neighbors,
	// multihop (RFC 5883) otherwise, unless bfd-multihop says.
	bfd         bool
	bfdInterval time.Duration
	bfdMult     uint8
	bfdMultihop int // 0 decide, 1 yes, 2 no

	// only lists the prefixes this neighbor gets, space-separated in
	// canonical form; empty means all of them. A string keeps neighbor
	// comparable, so reload can tell what changed.
	only string
}

// onlySet turns the announce-only list into a set; nil means everything.
func (n *neighbor) onlySet() map[netip.Prefix]bool {
	if n.only == "" {
		return nil
	}
	m := map[netip.Prefix]bool{}
	for _, f := range strings.Fields(n.only) {
		m[netip.MustParsePrefix(f)] = true
	}
	return m
}

// bfdIsMultihop says which kind of BFD session to run.
func (n *neighbor) bfdIsMultihop(localAS uint32) bool {
	switch n.bfdMultihop {
	case 1:
		return true
	case 2:
		return false
	}
	return n.multihop > 0 || n.remoteAS == localAS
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
	grTime       uint16 // graceful-restart time in seconds; 0 is off
	multipath    bool
	rpkiCache    string // host:port of an RTR cache; empty is off
	rpkiStrict   bool   // do not announce prefixes that are RPKI invalid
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
		if e1 != nil || e2 != nil || (h == 0 && l == 0) {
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

func yesNo(s string) (bool, error) {
	switch s {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, errors.New("takes yes or no")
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
		case nb != nil && key == "announce-only":
			if len(t) < 2 {
				return nil, fail("announce-only takes one or more prefixes")
			}
			var ps []string
			for _, tk := range t[1:] {
				p, e := netip.ParsePrefix(tk.s)
				if e != nil || p != p.Masked() {
					return nil, fail("bad prefix %q in announce-only", tk.s)
				}
				ps = append(ps, p.String())
			}
			sort.Strings(ps)
			nb.only = strings.Join(ps, " ")
			continue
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
				nb.ttlSecurity, err = yesNo(v)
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
				nb.acceptDefault, err = yesNo(v)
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
			case "tcp-ao-key":
				nb.aoKey = v
				if len(v) == 0 || len(v) > 80 {
					err = errors.New("tcp-ao-key must be 1 to 80 characters")
				}
			case "tcp-ao-algorithm":
				nb.aoAlg = v
				if aoAlgorithms[v].kernel == "" {
					err = errors.New("use hmac-sha1, aes-128-cmac or hmac-sha256")
				}
			case "tcp-ao-id":
				var id uint64
				id, err = parseUint(v, 255)
				nb.aoSendID = uint8(id)
				if !nb.aoRecvSet {
					nb.aoRecvID = uint8(id)
				}
			case "tcp-ao-recv-id":
				var id uint64
				id, err = parseUint(v, 255)
				nb.aoRecvID, nb.aoRecvSet = uint8(id), true
			case "bfd":
				nb.bfd, err = yesNo(v)
			case "bfd-interval":
				nb.bfdInterval, err = time.ParseDuration(v)
				if err == nil && (nb.bfdInterval < 10*time.Millisecond || nb.bfdInterval > time.Minute) {
					err = errors.New("bfd-interval must be between 10ms and 1m")
				}
			case "bfd-multiplier":
				var m uint64
				m, err = parseUint(v, 255)
				nb.bfdMult = uint8(m)
				if m == 0 {
					err = errors.New("bfd-multiplier must be 1 to 255")
				}
			case "bfd-multihop":
				var b bool
				b, err = yesNo(v)
				nb.bfdMultihop = 2
				if b {
					nb.bfdMultihop = 1
				}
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
				nb = &neighbor{port: 179, acceptDefault: true}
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
			case "graceful-restart":
				var g uint64
				g, err = parseUint(v, 4095)
				cfg.grTime = uint16(g)
			case "multipath":
				cfg.multipath, err = yesNo(v)
			case "rpki-cache":
				cfg.rpkiCache, err = hostPort(v, 3323)
			case "rpki-strict":
				cfg.rpkiStrict, err = yesNo(v)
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
	case c.rpkiStrict && c.rpkiCache == "":
		return errors.New("rpki-strict needs an rpki-cache")
	}
	known := map[netip.Prefix]bool{}
	for _, a := range c.announces {
		known[a.prefix] = true
	}
	for _, n := range c.neighbors {
		where := "neighbor " + n.addr.String()
		for p := range n.onlySet() {
			if !known[p] {
				return fmt.Errorf("%s: announce-only lists %s, which is not announced (no matching announce)", where, p)
			}
		}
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
			return fmt.Errorf("%s: default-metric, default-table and default-interface do nothing with accept-default no", where)
		}
		if n.acceptDefault && n.defTable == 0 {
			n.defTable = 254 // main
		}
		switch {
		case n.aoKey != "" && n.password != "":
			return fmt.Errorf("%s: use either password (TCP-MD5) or tcp-ao-key, not both", where)
		case n.aoKey == "" && (n.aoAlg != "" || n.aoSendID != 0 || n.aoRecvSet):
			return fmt.Errorf("%s: tcp-ao settings need a tcp-ao-key", where)
		case !n.bfd && (n.bfdInterval != 0 || n.bfdMult != 0 || n.bfdMultihop != 0):
			return fmt.Errorf("%s: bfd-interval, bfd-multiplier and bfd-multihop need bfd yes", where)
		}
		if n.aoKey != "" && n.aoAlg == "" {
			n.aoAlg = "hmac-sha1"
		}
		if n.bfd {
			if n.bfdInterval == 0 {
				n.bfdInterval = 300 * time.Millisecond
			}
			if n.bfdMult == 0 {
				n.bfdMult = 3
			}
		}
	}
	// Every neighbor needs its own table and metric, so its default route
	// never collides with another's. Metrics set in the file are kept; the
	// rest get the lowest free metric from 20 up. With multipath on, the
	// neighbors that share a table and metric (20 unless set) share one
	// route with a next hop for each of them.
	key := func(n *neighbor, m uint32) [3]uint32 {
		fam := uint32(4)
		if n.addr.Is6() {
			fam = 6
		}
		return [3]uint32{fam, n.defTable, m}
	}
	seen := map[[3]uint32]string{}
	for _, n := range c.neighbors {
		if !n.acceptDefault || n.defMetric == 0 {
			continue
		}
		if o, dup := seen[key(n, n.defMetric)]; dup && !c.multipath {
			return fmt.Errorf("neighbors %s and %s would install default routes in the same table with the same metric; give each its own default-metric", o, n.addr)
		}
		seen[key(n, n.defMetric)] = n.addr.String()
	}
	for _, n := range c.neighbors {
		if !n.acceptDefault || n.defMetric != 0 {
			continue
		}
		m := uint32(20)
		for seen[key(n, m)] != "" && !c.multipath {
			m++
		}
		n.defMetric = m
		seen[key(n, m)] = n.addr.String()
	}
	return nil
}
