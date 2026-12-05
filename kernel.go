package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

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
		s.mu.Lock()
		s.staleDef = false // announced again after a graceful restart
		s.mu.Unlock()
		s.setDefault(n.addr)
	case wd:
		s.setDefault(netip.Addr{})
	}
}

// setDefault installs (gw valid) or removes (gw invalid) this neighbor's
// default route in the kernel, through the shared default-route manager.
func (s *session) setDefault(gw netip.Addr) {
	s.defMu.Lock()
	defer s.defMu.Unlock()
	s.mu.Lock()
	cur := s.defGW
	s.mu.Unlock()
	if cur == gw {
		return
	}
	ok := s.dm.set(s.n, gw)
	if !ok {
		gw = netip.Addr{}
	}
	s.mu.Lock()
	s.defGW = gw
	s.mu.Unlock()
}

type defaultKey struct {
	v4            bool
	table, metric uint32
}

func keyOf(n *neighbor) defaultKey {
	return defaultKey{n.addr.Is4(), n.defTable, n.defMetric}
}

type nexthop struct {
	gw  netip.Addr
	oif int
}

// defaultManager owns every default route Sancak puts in the kernel. Each
// table and metric holds one route. Without multipath every neighbor has a
// metric of its own, so a route has one next hop; with multipath the
// neighbors sharing a table and metric share one ECMP route.
type defaultManager struct {
	mu    sync.Mutex
	want  map[defaultKey]map[*neighbor]nexthop
	have  map[defaultKey][]nexthop
	stale map[defaultKey]bool // left by the previous run after a graceful restart
	names map[defaultKey]string
}

func newDefaultManager() *defaultManager {
	return &defaultManager{
		want:  map[defaultKey]map[*neighbor]nexthop{},
		have:  map[defaultKey][]nexthop{},
		stale: map[defaultKey]bool{},
		names: map[defaultKey]string{},
	}
}

func (k defaultKey) String() string {
	return fmt.Sprintf("table %d metric %d", k.table, k.metric)
}

// set records this neighbor's default route and updates the kernel. It
// reports whether the neighbor's next hop is now installed.
func (m *defaultManager) set(n *neighbor, gw netip.Addr) bool {
	k := keyOf(n)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.want[k] == nil {
		m.want[k] = map[*neighbor]nexthop{}
	}
	if gw.IsValid() {
		nh := nexthop{gw: gw}
		if n.defIface != "" {
			ifc, err := net.InterfaceByName(n.defIface)
			if err != nil {
				log.Printf("neighbor %s: cannot install default route: %v", n, err)
				delete(m.want[k], n)
				m.apply(k)
				return false
			}
			nh.oif = ifc.Index
		}
		m.want[k][n] = nh
	} else {
		delete(m.want[k], n)
	}
	m.apply(k)
	if !gw.IsValid() {
		return false
	}
	for _, h := range m.have[k] {
		if h.gw == gw {
			return true
		}
	}
	return false
}

// adopt takes over the default routes a gracefully restarting previous run
// left in place. They stay until the neighbors have said what they want,
// or until expire is called.
func (m *defaultManager) adopt(ns []*neighbor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range ns {
		m.stale[keyOf(n)] = true
	}
}

// expire removes adopted routes that no neighbor has claimed.
func (m *defaultManager) expire() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.stale {
		log.Printf("graceful restart: default route in %s not confirmed by any neighbor in time", k)
		m.apply(k)
		delete(m.stale, k)
	}
}

// cleanup deletes a default route an earlier run left behind without a
// graceful restart. It only matches routes Sancak installs.
func (m *defaultManager) cleanup(n *neighbor) {
	k := keyOf(n)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stale[k] || len(m.have[k]) > 0 {
		return
	}
	r := kernelRoute{v4: k.v4, metric: k.metric, table: k.table}
	if err := netlinkDo(r.msg(rtmDelRoute, 0)); err == nil {
		log.Printf("removed a default route left in %s by an earlier run", k)
	}
}

// removeAll deletes every default route Sancak installed.
func (m *defaultManager) removeAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.want {
		m.want[k] = nil
		delete(m.stale, k)
		m.apply(k)
	}
}

// apply makes the kernel match what the neighbors want for one route.
// Called with m.mu held.
func (m *defaultManager) apply(k defaultKey) {
	var hops []nexthop
	for _, h := range m.want[k] {
		hops = append(hops, h)
	}
	sort.Slice(hops, func(i, j int) bool { return hops[i].gw.Less(hops[j].gw) })
	stale := m.stale[k]
	if len(hops) > 0 {
		delete(m.stale, k) // a neighbor has spoken: the route is ours again
	}
	have := m.have[k]
	if !stale && slices.Equal(hops, have) {
		return
	}
	r := kernelRoute{v4: k.v4, metric: k.metric, table: k.table, hops: hops}
	if len(hops) == 0 {
		if len(have) == 0 && !stale {
			return
		}
		if err := netlinkDo(r.msg(rtmDelRoute, 0)); err != nil && !errors.Is(err, syscall.ESRCH) {
			log.Printf("removing default route (%s): %v", k, err)
			return
		}
		log.Printf("default route removed (%s)", k)
		delete(m.have, k)
		return
	}
	// A route Sancak installed is replaced in place, so traffic never
	// sees a gap. Otherwise EXCL: never replace a route Sancak did not
	// create.
	flags := uint16(nlmFCreate | nlmFExcl)
	if len(have) > 0 || stale {
		flags = nlmFCreate | nlmFReplace
	}
	if err := netlinkDo(r.msg(rtmNewRoute, flags)); err != nil {
		switch {
		case errors.Is(err, syscall.EPERM):
			// Say it once, not on every UPDATE.
			if !permWarned.Swap(true) {
				log.Printf("cannot install default routes: no CAP_NET_ADMIN. Grant it, or set accept-default no on neighbors whose default you do not need")
			}
		case errors.Is(err, syscall.EEXIST):
			log.Printf("cannot install default route: another route already uses %s; choose a different default-metric", k)
		default:
			log.Printf("cannot install default route (%s): %v", k, err)
		}
		return
	}
	var gws []string
	for _, h := range hops {
		gws = append(gws, h.gw.String())
	}
	log.Printf("default route via %s installed (%s)", strings.Join(gws, " and "), k)
	m.have[k] = hops
}

var permWarned atomic.Bool

const (
	rtmNewRoute  = 24
	rtmDelRoute  = 25
	nlmFRequest  = 0x1
	nlmFAck      = 0x4
	nlmFReplace  = 0x100
	nlmFExcl     = 0x200
	nlmFCreate   = 0x400
	nlmsgError   = 2
	rtaOIF       = 4
	rtaGateway   = 5
	rtaPriority  = 6
	rtaMultipath = 9
	rtaTable     = 15
	rtprotBGP    = 186
	rtnUnicast   = 1
	rtnhFOnlink  = 4
)

type kernelRoute struct {
	v4     bool
	metric uint32
	table  uint32
	hops   []nexthop // none for a delete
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
	if len(k.hops) == 1 && k.hops[0].oif > 0 {
		rflags |= rtnhFOnlink
	}
	body = binary.NativeEndian.AppendUint32(body, rflags)
	body = rtattr(body, rtaTable, binary.NativeEndian.AppendUint32(nil, k.table))
	body = rtattr(body, rtaPriority, binary.NativeEndian.AppendUint32(nil, k.metric))
	switch {
	case len(k.hops) == 1:
		h := k.hops[0]
		body = rtattr(body, rtaGateway, h.gw.AsSlice())
		if h.oif > 0 {
			body = rtattr(body, rtaOIF, binary.NativeEndian.AppendUint32(nil, uint32(h.oif)))
		}
	case len(k.hops) > 1:
		// struct rtnexthop, each followed by its gateway
		var mp []byte
		for _, h := range k.hops {
			gw := rtattr(nil, rtaGateway, h.gw.AsSlice())
			fl := byte(0)
			if h.oif > 0 {
				fl = rtnhFOnlink
			}
			mp = binary.NativeEndian.AppendUint16(mp, uint16(8+len(gw)))
			mp = append(mp, fl, 0)
			mp = binary.NativeEndian.AppendUint32(mp, uint32(h.oif))
			mp = append(mp, gw...)
		}
		body = rtattr(body, rtaMultipath, mp)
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
