package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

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

// grCap is the graceful restart capability (RFC 4724) Sancak sends: the
// restart time, the R bit after a graceful restart, and every family with
// the F bit, because the services behind the prefixes keep forwarding
// while Sancak restarts.
func grCap(time uint16, restarting bool, fams []family) []byte {
	v := time & 0x0FFF
	if restarting {
		v |= 0x8000
	}
	b := []byte{capGR, byte(2 + 4*len(fams)), byte(v >> 8), byte(v)}
	for _, f := range fams {
		b = append(b, byte(f.afi>>8), byte(f.afi), byte(f.safi), 0x80)
	}
	return b
}

func buildOpen(localAS uint32, hold uint16, id netip.Addr, fams []family, gr []byte) []byte {
	as2 := uint16(localAS)
	if localAS > 65535 {
		as2 = asTrans
	}
	var caps []byte
	for _, f := range fams {
		caps = append(caps, capMP, 4, byte(f.afi>>8), byte(f.afi), 0, byte(f.safi))
	}
	caps = append(caps, capRouteRefresh, 0)
	caps = append(caps, gr...)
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

	gr     bool // graceful restart capability
	grTime uint16
	grFwd  map[family]bool // families whose forwarding the peer preserves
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
			case code == capGR && len(cv) >= 2 && (len(cv)-2)%4 == 0:
				p.gr = true
				p.grTime = binary.BigEndian.Uint16(cv) & 0x0FFF
				p.grFwd = map[family]bool{}
				for f := cv[2:]; len(f) >= 4; f = f[4:] {
					if f[3]&0x80 != 0 {
						p.grFwd[family{binary.BigEndian.Uint16(f), uint16(f[2])}] = true
					}
				}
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
	cfg     *config
	n       *neighbor
	rt      *routes
	dm      *defaultManager
	bfdHub  *bfdHub
	settled <-chan struct{} // closed when the first health checks are done
	kick    chan struct{}
	stop    chan struct{}
	done    chan struct{}

	// Set before stop is closed: the Cease subcode and reason sent.
	stopSub   byte
	stopMsg   string
	closeOnce sync.Once

	// draining tags every prefix to this neighbor with the
	// graceful-shutdown community, ahead of closing the session.
	draining atomic.Bool

	// only is the neighbor's announce-only set (nil: everything). Reload
	// swaps it without touching the session.
	only    atomic.Pointer[map[netip.Prefix]bool]
	onlyStr string // the list behind only; read and written under daemon.mu

	defMu    sync.Mutex // serializes setDefault
	staleDef bool       // default kept while the neighbor restarts (RFC 4724)
	staleGen int
	bfdState func() string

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
		if s.staleDef {
			line += " (kept while the neighbor restarts)"
		}
	}
	if s.bfdState != nil && s.state == "established" {
		line += ", BFD " + s.bfdState()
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
		if n.aoKey != "" {
			if serr = setAO(int(fd), n); serr != nil {
				serr = fmt.Errorf("setting TCP-AO key: %w", serr)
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
	// Until the session is established, stopping just closes the socket.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-s.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	raw, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(n.addr, n.port).String())
	if err != nil {
		return err
	}
	c := &conn{c: raw}
	defer raw.Close()
	unwatch := context.AfterFunc(ctx, func() { raw.Close() })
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
	var gr []byte
	if s.cfg.grTime > 0 {
		gr = grCap(s.cfg.grTime, grRestarting(), fams)
	}
	if err := c.write(buildOpen(s.cfg.localAS, n.holdTime, s.cfg.routerID, fams, gr)); err != nil {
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

	if !unwatch() {
		return nil // stopping
	}
	s.setState("established")
	fl := make([]string, 0, len(usable))
	for f := range usable {
		fl = append(fl, map[family]string{famV4: "IPv4", famV6: "IPv6"}[f])
	}
	sort.Strings(fl)
	extra := ""
	if s.cfg.grTime > 0 && po.gr {
		extra = ", graceful restart"
	}
	log.Printf("neighbor %s: established (AS%d, hold %ds, %s%s)", n, po.as, hold, strings.Join(fl, "+"), extra)
	return s.established(c, raw, localIP, po, usable, hold)
}

// peerNotification is a NOTIFICATION the neighbor sent us.
type peerNotification struct{ msg string }

func (e *peerNotification) Error() string { return e.msg }

var errBFDDown = errors.New("BFD session went down")

func describeNotification(b []byte) error {
	msg := fmt.Sprintf("peer sent notification %d/%d", b[0], b[1])
	// Administrative shutdown and reset can carry a reason (RFC 8203).
	if b[0] == 6 && (b[1] == 2 || b[1] == 4) && len(b) > 3 && int(b[2]) <= len(b)-3 {
		msg += fmt.Sprintf(": %q", strings.ToValidUTF8(string(b[3:3+int(b[2])]), "?"))
	}
	return &peerNotification{msg}
}

// endOfRIB builds the End-of-RIB marker for a family (RFC 4724).
func endOfRIB(f family) []byte {
	if f == famV4 {
		return newMsg(msgUpdate, []byte{0, 0, 0, 0})
	}
	attr := appendAttr(nil, flagOptional, attrMPUnreach, []byte{byte(f.afi >> 8), byte(f.afi), byte(f.safi)})
	b := []byte{0, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(attr)))
	return newMsg(msgUpdate, append(b, attr...))
}

// isEndOfRIB says whether an UPDATE body is the End-of-RIB marker for the
// session's family.
func isEndOfRIB(b []byte, v4 bool) bool {
	if v4 {
		return len(b) == 4 && b[0]|b[1]|b[2]|b[3] == 0
	}
	return len(b) == 10 && b[0]|b[1] == 0 && binary.BigEndian.Uint16(b[2:]) == 6 &&
		b[4]&^flagTransitive == flagOptional && b[5] == attrMPUnreach && b[6] == 3 &&
		b[7] == 0 && b[8] == afiIPv6 && b[9] == safiUnicast
}

// keepStale keeps the neighbor's default route while it restarts
// gracefully, for at most its restart time.
func (s *session) keepStale(d time.Duration) {
	s.mu.Lock()
	if !s.defGW.IsValid() {
		s.mu.Unlock()
		s.setDefault(netip.Addr{})
		return
	}
	s.staleDef = true
	s.staleGen++
	gen := s.staleGen
	s.mu.Unlock()
	log.Printf("neighbor %s: restarting gracefully; keeping its default route for up to %v", s.n, d)
	time.AfterFunc(d, func() { s.endStale(gen, "the neighbor did not come back within its restart time") })
}

// endStale removes a kept default route (gen 0 matches any).
func (s *session) endStale(gen int, why string) {
	s.mu.Lock()
	if !s.staleDef || (gen != 0 && gen != s.staleGen) {
		s.mu.Unlock()
		return
	}
	s.staleDef = false
	s.mu.Unlock()
	log.Printf("neighbor %s: removing the default route kept during its restart: %s", s.n, why)
	s.setDefault(netip.Addr{})
}

func (s *session) established(c *conn, raw net.Conn, localIP netip.Addr, po *peerOpen, usable map[family]bool, hold uint16) (exitErr error) {
	n := s.n
	fam := famV6
	if n.addr.Is4() {
		fam = famV4
	}
	if s.staleDef && !(s.cfg.grTime > 0 && po.gr && po.grFwd[fam]) {
		s.endStale(0, "it came back without graceful restart")
	}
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
		// Graceful restart helper (RFC 4724): if the TCP session just
		// dropped and the neighbor keeps forwarding while it restarts, keep
		// its default route until it is back or its restart time is over.
		var be *bgpError
		var pn *peerNotification
		dropped := exitErr != nil && !errors.As(exitErr, &be) && !errors.As(exitErr, &pn) && !errors.Is(exitErr, errBFDDown)
		if dropped && s.cfg.grTime > 0 && po.gr && po.grFwd[fam] && po.grTime > 0 {
			s.keepStale(time.Duration(po.grTime) * time.Second)
		} else {
			s.endStale(0, "the session ended")
			s.setDefault(netip.Addr{})
		}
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
				if isEndOfRIB(body, fam == famV4) {
					s.endStale(0, "the neighbor did not announce it again before End-of-RIB")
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
		if only := s.only.Load(); only != nil && *only != nil {
			w := make(map[netip.Prefix]route, len(want))
			for p, r := range want {
				if (*only)[p] {
					w[p] = r
				}
			}
			want = w
		}
		if s.draining.Load() {
			w := make(map[netip.Prefix]route, len(want))
			for p, r := range want {
				r.gshut = true
				w[p] = r
			}
			want = w
		}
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
			key := r.key()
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
	var bfdDown <-chan struct{}
	if n.bfd {
		bs, err := s.bfdHub.start(n, localIP, n.bfdIsMultihop(s.cfg.localAS))
		if err != nil {
			log.Printf("neighbor %s: BFD not started: %v", n, err)
		} else {
			defer bs.stop()
			bfdDown = bs.down
			s.mu.Lock()
			s.bfdState = bs.State
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				s.bfdState = nil
				s.mu.Unlock()
			}()
		}
	}

	// The first announcements wait until the health checks have had their
	// say, then End-of-RIB tells the neighbor the table is complete. After
	// a graceful restart that is the signal to drop what is stale.
	ready := false
	settled := s.settled
	for {
		select {
		case <-settled:
			settled = nil
			ready = true
			if err := reconcile(); err != nil {
				return err
			}
			for f := range usable {
				if err := c.write(endOfRIB(f)); err != nil {
					return err
				}
			}
		case <-ka:
			if err := c.write(newMsg(msgKeepalive, nil)); err != nil {
				return err
			}
		case <-s.kick:
			if !ready {
				continue
			}
			if err := reconcile(); err != nil {
				return err
			}
		case <-bfdDown:
			c.notify(6, 10, nil) // Cease, BFD Down (RFC 9384)
			return errBFDDown
		case f := <-refresh:
			if !ready {
				continue
			}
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
			sub, why := s.stopSub, s.stopMsg
			if sub == 0 {
				sub, why = 2, "Sancak is shutting down"
			}
			var data []byte
			if sub == 2 || sub == 4 {
				data = shutdownData(why)
			}
			c.notify(6, sub, data)
			log.Printf("neighbor %s: closed (%s)", n, why)
			return nil
		}
	}
}
