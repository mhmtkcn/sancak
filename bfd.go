package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------- BFD

// BFD (RFC 5880) notices a dead link or neighbor in well under a second,
// where BGP's hold timer takes up to 90. Sancak runs asynchronous mode
// only, without echo or demand mode, single-hop (RFC 5881, port 3784,
// TTL 255) or multihop (RFC 5883, port 4784). A BFD session runs while its
// BGP session is established; when BFD goes from Up to Down, the BGP
// session is closed at once.

const (
	bfdAdminDown = 0
	bfdDown      = 1
	bfdInit      = 2
	bfdUp        = 3

	bfdDiagNone        = 0
	bfdDiagTimeExpired = 1
	bfdDiagNeighborDn  = 3
	bfdDiagAdminDown   = 7

	bfdPortSingle = 3784
	bfdPortMulti  = 4784
	bfdSlowTx     = time.Second // RFC 5880 6.8.3: at most one per second while not Up

	ipRecvTTL        = 12 // IP_RECVTTL
	ipv6RecvHopLimit = 51 // IPV6_RECVHOPLIMIT
	ipv6HopLimit     = 52 // IPV6_HOPLIMIT
)

var bfdStateName = [...]string{"AdminDown", "Down", "Init", "Up"}

type bfdPacket struct {
	diag, state      byte
	poll, final      bool
	mult             byte
	myDisc, yourDisc uint32
	desiredTx, reqRx time.Duration
}

func (p *bfdPacket) marshal() []byte {
	b := make([]byte, 24)
	b[0] = 1<<5 | p.diag&0x1F
	b[1] = p.state << 6
	if p.poll {
		b[1] |= 0x20
	}
	if p.final {
		b[1] |= 0x10
	}
	b[2] = p.mult
	b[3] = 24
	binary.BigEndian.PutUint32(b[4:], p.myDisc)
	binary.BigEndian.PutUint32(b[8:], p.yourDisc)
	binary.BigEndian.PutUint32(b[12:], uint32(p.desiredTx/time.Microsecond))
	binary.BigEndian.PutUint32(b[16:], uint32(p.reqRx/time.Microsecond))
	// required min echo interval stays 0: no echo mode
	return b
}

// parseBFD applies the checks of RFC 5880 section 6.8.6 that need no
// session state.
func parseBFD(b []byte) (*bfdPacket, error) {
	if len(b) < 24 {
		return nil, errors.New("short packet")
	}
	if b[0]>>5 != 1 {
		return nil, fmt.Errorf("version %d", b[0]>>5)
	}
	ln := int(b[3])
	if ln < 24 || ln > len(b) {
		return nil, errors.New("bad length")
	}
	if b[1]&0x04 != 0 {
		return nil, errors.New("authentication is not supported")
	}
	if b[1]&0x01 != 0 {
		return nil, errors.New("multipoint bit set")
	}
	p := &bfdPacket{
		diag:      b[0] & 0x1F,
		state:     b[1] >> 6,
		poll:      b[1]&0x20 != 0,
		final:     b[1]&0x10 != 0,
		mult:      b[2],
		myDisc:    binary.BigEndian.Uint32(b[4:]),
		yourDisc:  binary.BigEndian.Uint32(b[8:]),
		desiredTx: time.Duration(binary.BigEndian.Uint32(b[12:])) * time.Microsecond,
		reqRx:     time.Duration(binary.BigEndian.Uint32(b[16:])) * time.Microsecond,
	}
	switch {
	case p.poll && p.final:
		return nil, errors.New("poll and final both set")
	case p.mult == 0:
		return nil, errors.New("detect multiplier is 0")
	case p.myDisc == 0:
		return nil, errors.New("my discriminator is 0")
	case p.yourDisc == 0 && p.state != bfdDown && p.state != bfdAdminDown:
		return nil, errors.New("your discriminator is 0 in state " + bfdStateName[p.state])
	}
	return p, nil
}

// bfdHub owns the receive sockets and hands packets to sessions.
type bfdHub struct {
	mu        sync.Mutex
	byDisc    map[uint32]*bfdSession
	listeners map[netip.AddrPort]*bfdListener
}

type bfdListener struct {
	c    *net.UDPConn
	refs int
}

func newBFDHub() *bfdHub {
	return &bfdHub{byDisc: map[uint32]*bfdSession{}, listeners: map[netip.AddrPort]*bfdListener{}}
}

type bfdSession struct {
	hub      *bfdHub
	n        *neighbor
	local    netip.Addr
	peer     netip.AddrPort
	multihop bool
	myDisc   uint32
	tx       *net.UDPConn
	lkey     netip.AddrPort
	rx       chan *bfdPacket
	quit     chan struct{}
	exited   chan struct{}
	down     chan struct{} // closed when the session falls from Up to Down
	downOnce sync.Once

	mu    sync.Mutex
	state byte
}

// start begins a BFD session to the neighbor from the local address of
// its BGP session.
func (h *bfdHub) start(n *neighbor, local netip.Addr, multihop bool) (*bfdSession, error) {
	port := uint16(bfdPortSingle)
	if multihop {
		port = bfdPortMulti
	}
	s := &bfdSession{
		hub: h, n: n, local: local, multihop: multihop,
		peer:   netip.AddrPortFrom(n.addr, port),
		lkey:   netip.AddrPortFrom(local, port),
		rx:     make(chan *bfdPacket, 16),
		quit:   make(chan struct{}),
		exited: make(chan struct{}),
		down:   make(chan struct{}),
		state:  bfdDown,
	}
	tx, err := bfdSender(local)
	if err != nil {
		return nil, err
	}
	s.tx = tx

	h.mu.Lock()
	l := h.listeners[s.lkey]
	if l == nil {
		c, err := bfdListen(s.lkey)
		if err != nil {
			h.mu.Unlock()
			tx.Close()
			return nil, err
		}
		l = &bfdListener{c: c}
		h.listeners[s.lkey] = l
		go h.receive(c, s.lkey)
	}
	l.refs++
	for {
		s.myDisc = rand.Uint32()
		if _, taken := h.byDisc[s.myDisc]; s.myDisc != 0 && !taken {
			break
		}
	}
	h.byDisc[s.myDisc] = s
	h.mu.Unlock()
	go s.run()
	return s, nil
}

// stop tells the neighbor the session is administratively down and ends it.
func (s *bfdSession) stop() {
	select {
	case <-s.quit:
	default:
		close(s.quit)
	}
	<-s.exited
	h := s.hub
	h.mu.Lock()
	delete(h.byDisc, s.myDisc)
	if l := h.listeners[s.lkey]; l != nil {
		if l.refs--; l.refs == 0 {
			l.c.Close()
			delete(h.listeners, s.lkey)
		}
	}
	h.mu.Unlock()
	s.tx.Close()
}

// adminDownAll tells every neighbor the BFD sessions are going down on
// purpose, before a graceful restart.
func (h *bfdHub) adminDownAll() {
	h.mu.Lock()
	var all []*bfdSession
	for _, s := range h.byDisc {
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		select {
		case <-s.quit:
		default:
			close(s.quit)
		}
		<-s.exited
	}
}

func (s *bfdSession) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bfdStateName[s.state]
}

// bfdSender opens the socket a session sends from: the BGP session's
// local address, a source port from 49152 to 65535, and TTL 255.
func bfdSender(local netip.Addr) (*net.UDPConn, error) {
	var lastErr error
	for i := 0; i < 32; i++ {
		port := 49152 + rand.IntN(16384)
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, uint16(port))))
		if err != nil {
			lastErr = err
			continue
		}
		rc, err := c.SyscallConn()
		if err == nil {
			var serr error
			rc.Control(func(fd uintptr) {
				if local.Is4() {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 255)
				} else {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
				}
			})
			err = serr
		}
		if err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
	return nil, fmt.Errorf("no free BFD source port: %w", lastErr)
}

// bfdListen opens a receive socket on the local address only, asking the
// kernel for each packet's TTL.
func bfdListen(at netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(network, address string, rc syscall.RawConn) error {
		var serr error
		rc.Control(func(fd uintptr) {
			// Lets another BFD daemon on the host use the same port on
			// another address.
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if serr != nil {
				return
			}
			if at.Addr().Is4() {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipRecvTTL, 1)
			} else {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6RecvHopLimit, 1)
			}
		})
		return serr
	}}
	pc, err := lc.ListenPacket(nil, "udp", at.String())
	if err != nil {
		if errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("cannot listen on %s for BFD: needs CAP_NET_BIND_SERVICE", at)
		}
		return nil, fmt.Errorf("cannot listen on %s for BFD: %w", at, err)
	}
	return pc.(*net.UDPConn), nil
}

// receivedTTL finds the TTL or hop limit in a packet's control messages.
func receivedTTL(oob []byte) int {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return -1
	}
	for _, m := range msgs {
		if len(m.Data) < 4 {
			continue
		}
		if (m.Header.Level == syscall.IPPROTO_IP && m.Header.Type == syscall.IP_TTL) ||
			(m.Header.Level == syscall.IPPROTO_IPV6 && m.Header.Type == ipv6HopLimit) {
			return int(binary.NativeEndian.Uint32(m.Data))
		}
	}
	return -1
}

func (h *bfdHub) receive(c *net.UDPConn, at netip.AddrPort) {
	buf := make([]byte, 512)
	oob := make([]byte, 128)
	for {
		n, oobn, _, from, err := c.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p, err := parseBFD(buf[:n])
		if err != nil {
			continue
		}
		src := from.Addr().Unmap()
		h.mu.Lock()
		var s *bfdSession
		if p.yourDisc != 0 {
			s = h.byDisc[p.yourDisc]
		} else {
			for _, x := range h.byDisc {
				if x.peer.Addr() == src && x.lkey == at {
					s = x
					break
				}
			}
		}
		h.mu.Unlock()
		// The packet must come from the session's neighbor, and a
		// single-hop packet must not have crossed a router (RFC 5881).
		if s == nil || s.peer.Addr() != src {
			continue
		}
		if !s.multihop && receivedTTL(oob[:oobn]) != 255 {
			continue
		}
		select {
		case s.rx <- p:
		default:
		}
	}
}

// run is the session's state machine (RFC 5880 section 6.8).
func (s *bfdSession) run() {
	defer close(s.exited)
	n := s.n
	var (
		state       = byte(bfdDown)
		diag        = byte(bfdDiagNone)
		remoteDisc  uint32
		remoteMinRx = time.Microsecond // until the neighbor says otherwise
		remoteTx    time.Duration
		remoteMult  byte
		desiredTx   = bfdSlowTx
		polling     bool
		finalDue    bool
	)
	setState := func(st byte) {
		if st == state {
			return
		}
		old := state
		state = st
		s.mu.Lock()
		s.state = st
		s.mu.Unlock()
		want := bfdSlowTx
		if st == bfdUp {
			want = n.bfdInterval
		}
		if want != desiredTx {
			desiredTx, polling = want, true
		}
		switch {
		case st == bfdUp:
			log.Printf("neighbor %s: BFD up (%v x %d)", n, n.bfdInterval, n.bfdMult)
		case old == bfdUp:
			log.Printf("neighbor %s: BFD down (%s)", n, bfdDiagName(diag))
			s.downOnce.Do(func() { close(s.down) })
		}
	}
	send := func(final bool) {
		p := bfdPacket{diag: diag, state: state, poll: polling && !final, final: final,
			mult: n.bfdMult, myDisc: s.myDisc, yourDisc: remoteDisc,
			desiredTx: desiredTx, reqRx: n.bfdInterval}
		s.tx.WriteToUDPAddrPort(p.marshal(), s.peer)
	}
	txInterval := func() time.Duration {
		iv := max(desiredTx, remoteMinRx)
		// 75% to 100% of the interval, or to 90% with a multiplier of 1.
		top := 25
		if n.bfdMult == 1 {
			top = 15
		}
		return iv * time.Duration(75+rand.IntN(top+1)) / 100
	}
	txTimer := time.NewTimer(0)
	detect := time.NewTimer(time.Hour)
	detect.Stop()
	defer txTimer.Stop()
	defer detect.Stop()

	for {
		select {
		case <-s.quit:
			diag, state = bfdDiagAdminDown, bfdAdminDown
			for i := 0; i < 3; i++ {
				send(false)
			}
			return
		case <-txTimer.C:
			if remoteMinRx > 0 || remoteDisc == 0 {
				send(false)
			}
			txTimer.Reset(txInterval())
		case <-detect.C:
			if state == bfdInit || state == bfdUp {
				diag = bfdDiagTimeExpired
				remoteDisc = 0
				setState(bfdDown)
			}
		case p := <-s.rx:
			if p.final && polling {
				polling = false
			}
			remoteDisc = p.myDisc
			remoteMinRx = p.reqRx
			remoteTx = p.desiredTx
			remoteMult = p.mult
			switch {
			case p.state == bfdAdminDown:
				if state != bfdDown {
					diag = bfdDiagNeighborDn
					setState(bfdDown)
				}
			case state == bfdDown && p.state == bfdDown:
				setState(bfdInit)
			case state == bfdDown && p.state == bfdInit:
				setState(bfdUp)
			case state == bfdInit && (p.state == bfdInit || p.state == bfdUp):
				setState(bfdUp)
			case state == bfdUp && p.state == bfdDown:
				diag = bfdDiagNeighborDn
				setState(bfdDown)
			}
			if state == bfdInit || state == bfdUp {
				if state == bfdUp {
					diag = bfdDiagNone
				}
				detect.Reset(time.Duration(remoteMult) * max(n.bfdInterval, remoteTx))
			}
			finalDue = p.poll
			if finalDue {
				send(true)
			}
		}
	}
}

func bfdDiagName(d byte) string {
	switch d {
	case bfdDiagTimeExpired:
		return "control detection time expired"
	case bfdDiagNeighborDn:
		return "neighbor signaled session down"
	case bfdDiagAdminDown:
		return "administratively down"
	}
	return fmt.Sprintf("diagnostic %d", d)
}
