package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- RPKI

// Route origin validation (RFC 6811) of the prefixes Sancak announces,
// using validated ROA payloads (VRPs) from a local RPKI cache such as
// Routinator, StayRTR or rpki-client behind StayRTR, over the RPKI-to-Router
// protocol (RTR, RFC 8210 version 1, falling back to RFC 6810 version 0).
//
// Sancak does no cryptography here: the cache fetches and checks the RPKI
// signatures, and RTR runs over plain TCP, so the cache should be on the
// same host or a trusted network. Only VRPs that cover an announced prefix
// are kept, so memory stays tiny however large the RPKI gets.

type rpkiState int

const (
	rpkiUnknown  rpkiState = iota // no cache, not in sync yet, or data expired
	rpkiValid                     // a ROA covers it for our AS, within max length
	rpkiInvalid                   // ROAs cover it, but none for our AS and length
	rpkiNotFound                  // no ROA covers it
)

func (s rpkiState) String() string {
	return [...]string{"unknown", "valid", "invalid", "not-found"}[s]
}

type vrp struct {
	prefix netip.Prefix
	maxLen uint8
	asn    uint32
}

func (v vrp) String() string {
	return fmt.Sprintf("%s max /%d AS%d", v.prefix, v.maxLen, v.asn)
}

// covers says whether the VRP's prefix covers p (RFC 6811 section 2).
func (v vrp) covers(p netip.Prefix) bool {
	return v.prefix.Addr().Is4() == p.Addr().Is4() && v.prefix.Bits() <= p.Bits() && v.prefix.Contains(p.Addr())
}

// originValidate is RFC 6811 route origin validation of prefix p announced
// with origin AS origin. It also returns the covering VRPs, for messages.
func originValidate(vrps map[vrp]struct{}, p netip.Prefix, origin uint32) (rpkiState, []vrp) {
	var covering []vrp
	state := rpkiNotFound
	for v := range vrps {
		if !v.covers(p) {
			continue
		}
		covering = append(covering, v)
		if v.asn != 0 && v.asn == origin && p.Bits() <= int(v.maxLen) {
			state = rpkiValid
		} else if state != rpkiValid {
			state = rpkiInvalid
		}
	}
	sort.Slice(covering, func(i, j int) bool { return covering[i].String() < covering[j].String() })
	return state, covering
}

// RTR PDU types.
const (
	rtrSerialNotify  = 0
	rtrSerialQuery   = 1
	rtrResetQuery    = 2
	rtrCacheResponse = 3
	rtrIPv4Prefix    = 4
	rtrIPv6Prefix    = 6
	rtrEndOfData     = 7
	rtrCacheReset    = 8
	rtrRouterKey     = 9
	rtrErrorReport   = 10

	rtrErrNoData             = 2
	rtrErrUnsupportedVersion = 4

	rtrMaxPDU = 64 << 10
)

type rtrPDU struct {
	version, typ byte
	session      uint16 // or error code
	body         []byte // after the 8-byte header
}

func readRTR(r io.Reader) (*rtrPDU, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[4:])
	if n < 8 || n > rtrMaxPDU {
		return nil, fmt.Errorf("bad RTR PDU length %d", n)
	}
	p := &rtrPDU{version: h[0], typ: h[1], session: binary.BigEndian.Uint16(h[2:]), body: make([]byte, n-8)}
	if _, err := io.ReadFull(r, p.body); err != nil {
		return nil, err
	}
	return p, nil
}

func rtrQuery(version, typ byte, session uint16, serial *uint32) []byte {
	b := []byte{version, typ, 0, 0, 0, 0, 0, 8}
	binary.BigEndian.PutUint16(b[2:], session)
	if serial != nil {
		b = binary.BigEndian.AppendUint32(b, *serial)
		binary.BigEndian.PutUint32(b[4:], 12)
	}
	return b
}

// rtrClient keeps a copy of the VRPs that matter to us from one cache.
type rtrClient struct {
	addr     string
	onChange func()

	mu        sync.Mutex
	interest  []netip.Prefix
	keptFor   map[netip.Prefix]bool // the interest the VRPs were filtered for
	vrps      map[vrp]struct{}
	synced    bool
	lastSync  time.Time
	session   uint16
	serial    uint32
	version   byte
	refresh   time.Duration
	retry     time.Duration
	expire    time.Duration
	connected bool
	lastErr   string

	resync chan struct{}
	done   chan struct{}
	conn   net.Conn
}

func newRTRClient(addr string, interest []netip.Prefix, onChange func()) *rtrClient {
	c := &rtrClient{addr: addr, onChange: onChange, interest: interest, version: 1,
		refresh: time.Hour, retry: 10 * time.Minute, expire: 2 * time.Hour,
		resync: make(chan struct{}, 1), done: make(chan struct{})}
	go c.run()
	return c
}

func (c *rtrClient) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
	default:
		close(c.done)
		if c.conn != nil {
			c.conn.Close()
		}
	}
}

// setInterest changes the prefixes to validate. VRPs were only kept for the
// old ones, so a new prefix asks the cache for everything again.
func (c *rtrClient) setInterest(ps []netip.Prefix) {
	c.mu.Lock()
	c.interest = ps
	need := false
	for _, p := range ps {
		if !c.keptFor[p] {
			need = true
		}
	}
	c.mu.Unlock()
	if need {
		select {
		case c.resync <- struct{}{}:
		default:
		}
	}
}

func (c *rtrClient) wanted(v vrp, interest []netip.Prefix) bool {
	for _, p := range interest {
		if v.covers(p) {
			return true
		}
	}
	return false
}

// state validates one prefix announced by origin.
func (c *rtrClient) state(p netip.Prefix, origin uint32) (rpkiState, []vrp) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.synced || !c.keptFor[p] || time.Since(c.lastSync) > c.expire {
		return rpkiUnknown, nil
	}
	return originValidate(c.vrps, p, origin)
}

func (c *rtrClient) status() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "rpki cache %s: ", c.addr)
	switch {
	case c.synced && time.Since(c.lastSync) > c.expire:
		fmt.Fprintf(&b, "data expired (last update %v ago)", time.Since(c.lastSync).Round(time.Second))
	case c.synced:
		fmt.Fprintf(&b, "in sync (RTR version %d, session %d, serial %d), %d VRPs cover our prefixes, updated %v ago",
			c.version, c.session, c.serial, len(c.vrps), time.Since(c.lastSync).Round(time.Second))
	default:
		b.WriteString("not in sync yet")
	}
	if !c.connected && c.lastErr != "" {
		fmt.Fprintf(&b, "; not connected: %s", c.lastErr)
	}
	return b.String()
}

func (c *rtrClient) run() {
	backoff := time.Second
	for {
		start := time.Now()
		err := c.connect()
		c.mu.Lock()
		c.connected = false
		if err != nil {
			c.lastErr = err.Error()
		}
		retry := c.retry
		c.mu.Unlock()
		select {
		case <-c.done:
			return
		default:
		}
		var vErr *rtrVersionError
		if errors.As(err, &vErr) {
			continue // reconnect at once with the version the cache speaks
		}
		if err != nil {
			log.Printf("rpki cache %s: %v", c.addr, err)
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		wait := min(backoff, retry, 30*time.Second)
		backoff *= 2
		select {
		case <-c.done:
			return
		case <-time.After(wait):
		}
	}
}

type rtrVersionError struct{ v byte }

func (e *rtrVersionError) Error() string { return fmt.Sprintf("cache speaks RTR version %d", e.v) }

// connect runs one RTR session until it fails or the client stops.
func (c *rtrClient) connect() error {
	conn, err := net.DialTimeout("tcp", c.addr, 5*time.Second)
	if err != nil {
		return err
	}
	c.mu.Lock()
	select {
	case <-c.done:
		c.mu.Unlock()
		conn.Close()
		return nil
	default:
	}
	c.conn, c.connected, c.lastErr = conn, true, ""
	version, session, serial := c.version, c.session, c.serial
	c.mu.Unlock()
	defer conn.Close()

	pdus := make(chan *rtrPDU)
	errc := make(chan error, 1)
	go func() {
		for {
			p, err := readRTR(conn)
			if err != nil {
				errc <- err
				return
			}
			select {
			case pdus <- p:
			case <-c.done:
				return
			}
		}
	}()

	send := func(b []byte) error {
		conn.SetWriteDeadline(time.Now().Add(writeWait))
		_, err := conn.Write(b)
		return err
	}
	// Every connection starts with a Reset Query: a restarted cache has a
	// new session ID, and some caches just close the connection on a Serial
	// Query for an old one. Data from before stays in use until the new
	// transfer ends, and incremental updates follow on this connection.
	var staging map[vrp]struct{}
	var stagingFor []netip.Prefix
	resetPending := true
	query := func(reset bool) error {
		resetPending = reset
		if reset {
			return send(rtrQuery(version, rtrResetQuery, 0, nil))
		}
		return send(rtrQuery(version, rtrSerialQuery, session, &serial))
	}
	if err := query(true); err != nil {
		return err
	}
	inTransfer, wantReset := false, false
	refresh := time.NewTimer(c.refreshInterval())
	defer refresh.Stop()

	for {
		select {
		case <-c.done:
			return nil
		case err := <-errc:
			if errors.Is(err, io.EOF) {
				return errors.New("the cache closed the connection")
			}
			return err
		case <-c.resync:
			if !inTransfer {
				if err := query(true); err != nil {
					return err
				}
			} else {
				wantReset = true // once this transfer is done
			}
		case <-refresh.C:
			if !inTransfer {
				if err := query(false); err != nil {
					return err
				}
			}
			refresh.Reset(c.refreshInterval())
		case p := <-pdus:
			if p.version != version {
				if p.version < version {
					c.mu.Lock()
					c.version = p.version
					c.mu.Unlock()
					return &rtrVersionError{p.version}
				}
				return fmt.Errorf("unexpected RTR version %d", p.version)
			}
			switch p.typ {
			case rtrSerialNotify:
				if !inTransfer {
					if err := query(false); err != nil {
						return err
					}
				}
			case rtrCacheResponse:
				inTransfer = true
				c.mu.Lock()
				if resetPending {
					stagingFor = c.interest
					staging = map[vrp]struct{}{}
				} else {
					// Incremental: still filtered for what we kept before.
					stagingFor = nil
					for q := range c.keptFor {
						stagingFor = append(stagingFor, q)
					}
					staging = make(map[vrp]struct{}, len(c.vrps))
					for v := range c.vrps {
						staging[v] = struct{}{}
					}
				}
				c.mu.Unlock()
				session = p.session
			case rtrIPv4Prefix, rtrIPv6Prefix:
				if !inTransfer {
					return errors.New("prefix PDU outside a transfer")
				}
				v, announce, err := parseRTRPrefix(p)
				if err != nil {
					return err
				}
				if announce {
					if c.wanted(v, stagingFor) {
						staging[v] = struct{}{}
					}
				} else {
					delete(staging, v)
				}
			case rtrEndOfData:
				if !inTransfer {
					return errors.New("End of Data outside a transfer")
				}
				if p.session != session {
					return errors.New("End of Data for another session")
				}
				if len(p.body) < 4 {
					return errors.New("short End of Data")
				}
				serial = binary.BigEndian.Uint32(p.body)
				inTransfer = false
				c.mu.Lock()
				if version >= 1 && len(p.body) >= 16 {
					c.refresh = clampDur(binary.BigEndian.Uint32(p.body[4:]), time.Second, 24*time.Hour)
					c.retry = clampDur(binary.BigEndian.Uint32(p.body[8:]), time.Second, 2*time.Hour)
					c.expire = clampDur(binary.BigEndian.Uint32(p.body[12:]), 10*time.Minute, 172800*time.Second)
				}
				changed := !c.synced || len(staging) != len(c.vrps)
				if !changed {
					for v := range staging {
						if _, ok := c.vrps[v]; !ok {
							changed = true
							break
						}
					}
				}
				c.vrps = staging
				if len(stagingFor) != len(c.keptFor) {
					changed = true
				}
				newKept := map[netip.Prefix]bool{}
				for _, q := range stagingFor {
					newKept[q] = true
				}
				missing := false
				for _, q := range c.interest {
					if !newKept[q] {
						missing = true
					}
				}
				c.keptFor = newKept
				c.synced, c.lastSync, c.session, c.serial = true, time.Now(), session, serial
				c.mu.Unlock()
				resetPending = false
				if changed && c.onChange != nil {
					c.onChange()
				}
				refresh.Reset(c.refreshInterval())
				if wantReset || missing {
					wantReset = false
					if err := query(true); err != nil {
						return err
					}
				}
			case rtrCacheReset:
				inTransfer = false
				if err := query(true); err != nil {
					return err
				}
			case rtrRouterKey:
				// BGPsec keys: not used by an announce-only speaker
			case rtrErrorReport:
				code := p.session
				text := rtrErrorText(p.body)
				if code == rtrErrUnsupportedVersion && version > 0 {
					c.mu.Lock()
					c.version = version - 1
					c.mu.Unlock()
					return &rtrVersionError{version - 1}
				}
				if code == rtrErrNoData {
					return errors.New("the cache has no data yet")
				}
				return fmt.Errorf("the cache reported error %d: %s", code, text)
			default:
				// Newer PDU types (ASPA and others): skipped.
			}
		}
	}
}

func (c *rtrClient) refreshInterval() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refresh
}

func clampDur(s uint32, lo, hi time.Duration) time.Duration {
	return min(max(time.Duration(s)*time.Second, lo), hi)
}

func parseRTRPrefix(p *rtrPDU) (vrp, bool, error) {
	n := 12
	if p.typ == rtrIPv6Prefix {
		n = 24
	}
	b := p.body
	if len(b) != n {
		return vrp{}, false, errors.New("bad prefix PDU length")
	}
	flags, plen, maxLen := b[0], int(b[1]), b[2]
	var addr netip.Addr
	if p.typ == rtrIPv4Prefix {
		addr = netip.AddrFrom4([4]byte(b[4:8]))
	} else {
		addr = netip.AddrFrom16([16]byte(b[4:20]))
	}
	pfx, err := addr.Prefix(plen)
	if err != nil || plen > int(maxLen) || int(maxLen) > addr.BitLen() || pfx.Addr() != addr {
		return vrp{}, false, fmt.Errorf("bad prefix PDU %s/%d max %d", addr, plen, maxLen)
	}
	return vrp{prefix: pfx, maxLen: maxLen, asn: binary.BigEndian.Uint32(b[n-4:])}, flags&1 == 1, nil
}

func rtrErrorText(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	n := int(binary.BigEndian.Uint32(b))
	if 4+n+4 > len(b) {
		return ""
	}
	t := b[4+n:]
	m := int(binary.BigEndian.Uint32(t))
	if 4+m > len(t) {
		return ""
	}
	return string(t[4 : 4+m])
}

// rpkiMessage explains a validation result in a log line.
func rpkiMessage(p netip.Prefix, origin uint32, s rpkiState, covering []vrp, strict bool) string {
	switch s {
	case rpkiValid:
		return fmt.Sprintf("%s is RPKI valid for AS%d", p, origin)
	case rpkiNotFound:
		return fmt.Sprintf("warning: %s has no ROA (RPKI not-found): networks that prefer valid routes will rank it lower; create a ROA for AS%d with max length /%d", p, origin, p.Bits())
	case rpkiInvalid:
		var l []string
		for _, v := range covering {
			l = append(l, v.String())
		}
		msg := fmt.Sprintf("warning: %s is RPKI INVALID for AS%d (ROAs: %s): networks that drop invalid routes will not carry it; fix the ROA", p, origin, strings.Join(l, ", "))
		if strict {
			msg += "; rpki-strict: not announcing it"
		}
		return msg
	}
	return fmt.Sprintf("%s: RPKI state unknown", p)
}
