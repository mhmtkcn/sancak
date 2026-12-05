package main

import (
	crand "crypto/rand"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- routes

// route is what should be announced for one prefix right now.
type route struct {
	a     *announce
	gshut bool // tagged with the GRACEFUL_SHUTDOWN community before withdrawal
}

// key identifies what was sent for a prefix, so a change in its
// attributes (after a reload) or its graceful-shutdown tag is sent again.
func (r route) key() string {
	a := r.a
	return fmt.Sprintf("%v %v %v %d %d", r.gshut, a.communities, a.large, a.prepend, a.med)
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

func (r *routes) unsubscribe(c chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, x := range r.subs {
		if x == c {
			r.subs = append(r.subs[:i:i], r.subs[i+1:]...)
			return
		}
	}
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
	rpki       rpkiState
	rpkiLogged rpkiState // last state logged; -1 forces a fresh log line
}

type announcer struct {
	rt       *routes
	mu       sync.Mutex
	cfg      *config
	states   []*prefixState
	leaving  map[netip.Prefix]*leaving // removed by a reload, being drained
	drainAt  time.Time                 // when draining started; zero when not draining
	stopping bool
	wake     chan struct{}
	recheck  chan struct{} // re-evaluate RPKI and routes without running health checks
	ticks    int
	settled  chan struct{} // closed once every prefix has had its first verdict
	rpki     *rtrClient    // nil without rpki-cache
}

type leaving struct {
	a     *announce
	since time.Time
}

func newAnnouncer(cfg *config, rt *routes) *announcer {
	an := &announcer{cfg: cfg, rt: rt, wake: make(chan struct{}, 1), recheck: make(chan struct{}, 1), settled: make(chan struct{}),
		leaving: map[netip.Prefix]*leaving{}}
	for _, a := range cfg.announces {
		an.states = append(an.states, &prefixState{a: a, up: len(a.checks) == 0})
	}
	return an
}

// setRPKI switches the RTR cache used for origin validation; nil turns it
// off. Every prefix is logged again once the new cache is in sync.
func (an *announcer) setRPKI(c *rtrClient) {
	an.mu.Lock()
	an.rpki = c
	for _, st := range an.states {
		st.rpki, st.rpkiLogged = rpkiUnknown, -1
	}
	an.mu.Unlock()
	an.rpkiChanged()
}

// rpkiChanged re-evaluates RPKI states and the routes to announce. It does
// not run a health-check round, so rise and fall keep their timing.
func (an *announcer) rpkiChanged() {
	select {
	case an.recheck <- struct{}{}:
	default:
	}
}

func prefixesOf(cfg *config) []netip.Prefix {
	var ps []netip.Prefix
	for _, a := range cfg.announces {
		ps = append(ps, a.prefix)
	}
	return ps
}

func (an *announcer) poke() {
	select {
	case an.wake <- struct{}{}:
	default:
	}
}

func (an *announcer) stop() {
	an.mu.Lock()
	an.stopping = true
	an.mu.Unlock()
	an.poke()
}

// reload switches to a new configuration. Prefixes that stay keep their
// health state; new ones start down until their checks pass (or up when
// they have none); removed ones carry the graceful-shutdown community for
// shutdown-delay and are then withdrawn.
func (an *announcer) reload(cfg *config) {
	an.mu.Lock()
	old := map[netip.Prefix]*prefixState{}
	for _, st := range an.states {
		old[st.a.prefix] = st
	}
	var states []*prefixState
	for _, a := range cfg.announces {
		delete(an.leaving, a.prefix)
		st := old[a.prefix]
		switch {
		case st == nil:
			st = &prefixState{a: a, up: len(a.checks) == 0}
			log.Printf("reload: %s added", a.prefix)
		case !reflect.DeepEqual(st.a.checks, a.checks):
			// Keep it up or down as it is; the new checks decide from here.
			st = &prefixState{a: a, up: st.up && len(st.a.checks) > 0 || len(a.checks) == 0}
			log.Printf("reload: %s health checks changed", a.prefix)
		default:
			st.a = a
		}
		delete(old, a.prefix)
		states = append(states, st)
	}
	now := time.Now()
	for p, st := range old {
		log.Printf("reload: %s removed", p)
		if st.up && an.drainAt.IsZero() {
			an.leaving[p] = &leaving{a: st.a, since: now}
		}
	}
	for _, st := range states {
		st.rpkiLogged = -1 // say the RPKI state of every prefix again
	}
	an.states = states
	an.cfg = cfg
	an.mu.Unlock()
	an.poke()
}

func (an *announcer) run() {
	checks := true
	var next time.Time
	for {
		an.tickWith(checks)
		if checks {
			an.mu.Lock()
			next = time.Now().Add(an.cfg.interval)
			an.mu.Unlock()
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-t.C:
			checks = true
		case <-an.wake:
			t.Stop()
			checks = true
		case <-an.recheck:
			// RPKI changed: re-evaluate now; health checks keep their timing.
			t.Stop()
			checks = false
		}
	}
}

func (an *announcer) tick() { an.tickWith(true) }

// tickWith runs a round of health checks (unless checks is false) and
// works out the routes to announce.
func (an *announcer) tickWith(checks bool) {
	an.mu.Lock()
	cfg := an.cfg
	states := an.states
	an.mu.Unlock()

	var wg sync.WaitGroup
	results := make([]error, len(states))
	for i, st := range states {
		if len(st.a.checks) == 0 || !checks {
			continue
		}
		wg.Add(1)
		go func(i int, a *announce) {
			defer wg.Done()
			for _, c := range a.checks {
				if err := c.run(cfg.timeout); err != nil {
					results[i] = fmt.Errorf("%s: %v", c, err)
					return
				}
			}
		}(i, st.a)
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

	for _, st := range states {
		if an.rpki == nil {
			st.rpki = rpkiUnknown
			continue
		}
		s, covering := an.rpki.state(st.a.prefix, cfg.localAS)
		st.rpki = s
		if s != rpkiUnknown && s != st.rpkiLogged {
			st.rpkiLogged = s
			log.Print(rpkiMessage(st.a.prefix, cfg.localAS, s, covering, cfg.rpkiStrict))
		}
	}

	want := map[netip.Prefix]route{}
	for i, st := range states {
		if len(st.a.checks) > 0 && checks {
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
		if cfg.rpkiStrict && st.rpki == rpkiInvalid {
			continue
		}
		if an.drainAt.IsZero() {
			want[st.a.prefix] = route{a: st.a}
		} else if now.Sub(an.drainAt) < cfg.shutdownWait {
			want[st.a.prefix] = route{a: st.a, gshut: true}
		}
	}
	for p, l := range an.leaving {
		if now.Sub(l.since) < cfg.shutdownWait && an.drainAt.IsZero() {
			want[p] = route{a: l.a, gshut: true}
		} else {
			delete(an.leaving, p)
		}
	}
	an.rt.set(want)

	// Settled once every checked prefix is up or has failed fall times in
	// a row, or after rise+fall rounds at the latest.
	if !checks {
		return
	}
	an.ticks++
	decided := true
	for _, st := range states {
		if len(st.a.checks) > 0 && !st.up && st.failN < cfg.fall {
			decided = false
		}
	}
	if decided || an.ticks >= cfg.rise+cfg.fall {
		select {
		case <-an.settled:
		default:
			close(an.settled)
		}
	}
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
		if an.rpki != nil {
			line += ", RPKI " + st.rpki.String()
			if an.cfg.rpkiStrict && st.rpki == rpkiInvalid {
				line += " (held back by rpki-strict)"
			}
		}
		if st.lastErr != "" {
			line += " (last check: " + st.lastErr + ")"
		}
		out = append(out, line)
	}
	if !an.drainAt.IsZero() {
		out = append(out, "draining since "+an.drainAt.Format(time.RFC3339))
	}
	if an.rpki != nil {
		out = append(out, an.rpki.status())
	}
	return out
}
