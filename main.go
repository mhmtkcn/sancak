// Sancak - a small, announce-only BGP speaker for anycast services.
//
// One static binary, no dependencies outside the Go standard library.
// It opens BGP sessions to your routers, announces the prefixes in its
// configuration while their health checks pass, and withdraws them when
// they fail. The only route it ever takes from a neighbor is a default
// route, installed in the kernel; every other UPDATE is dropped unread.
// See README.md.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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
	capGR           = 64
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

// ---------------------------------------------------------------- main

func loadConfig(path string) (*config, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("config must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("configuration too large")
	}
	cfg, err := parseConfig(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, n := range cfg.neighbors {
		if n.password != "" || n.aoKey != "" {
			owner, ok := st.Sys().(*syscall.Stat_t)
			if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) || st.Mode().Perm()&0o137 != 0 {
				return nil, fmt.Errorf("%s contains BGP authentication keys: require mode 0640 or stricter", path)
			}
			break
		}
	}
	if adv := md5Advice(cfg, kernelHasAO()); len(adv) > 0 {
		for _, a := range adv {
			log.Printf("warning: %s", a)
		}
	}
	return cfg, nil
}

// startRPKI connects to the configured RTR cache, replacing any earlier one.
func (d *daemon) startRPKI(cfg *config) {
	had := d.rpki != nil
	if d.rpki != nil {
		d.rpki.stop()
		d.rpki = nil
	}
	if cfg.rpkiCache != "" {
		d.rpki = newRTRClient(cfg.rpkiCache, prefixesOf(cfg), d.an.rpkiChanged)
		log.Printf("rpki: validating announced prefixes against the cache at %s", cfg.rpkiCache)
		d.an.setRPKI(d.rpki)
	} else if had {
		d.an.setRPKI(nil)
	}
}

// grRestartUntil is set when this run follows a graceful restart: until
// then, OPENs carry the restart (R) bit.
var grRestartUntil time.Time

func grRestarting() bool { return time.Now().Before(grRestartUntil) }

const grMarker = "graceful-restart"

type daemon struct {
	path     string
	stateDir string
	rt       *routes
	an       *announcer
	dm       *defaultManager
	bfd      *bfdHub
	rpki     *rtrClient

	mu       sync.Mutex
	stopping bool
	cfg      *config
	sessions map[netip.Addr]*session
	all      map[*session]bool   // including ones being retired
	retiring map[netip.Addr]bool // drained and closed; restarted when gone
}

func (d *daemon) startSession(cfg *config, n *neighbor) {
	s := &session{cfg: cfg, n: n, rt: d.rt, dm: d.dm, bfdHub: d.bfd, settled: d.an.settled,
		kick: d.rt.subscribe(), stop: make(chan struct{}), done: make(chan struct{}), since: time.Now()}
	only := n.onlySet()
	s.only.Store(&only)
	s.onlyStr = n.only
	d.sessions[n.addr] = s
	d.all[s] = true
	go func() {
		s.run()
		d.rt.unsubscribe(s.kick)
		d.mu.Lock()
		delete(d.all, s)
		d.mu.Unlock()
	}()
}

// close ends a session once, with the given Cease subcode and reason.
func (s *session) close(sub byte, why string) {
	s.closeOnce.Do(func() {
		s.stopSub, s.stopMsg = sub, why
		close(s.stop)
	})
}

// retire drains a session for shutdown-delay, closes it, and once it is
// gone starts the neighbor again if the configuration (by then) still has
// it. Called with d.mu held.
func (d *daemon) retire(s *session, sub byte, why string, cfg *config) {
	delete(d.sessions, s.n.addr)
	d.retiring[s.n.addr] = true
	wait := cfg.shutdownWait
	go func() {
		s.mu.Lock()
		up := s.state == "established"
		s.mu.Unlock()
		if up && wait > 0 {
			log.Printf("neighbor %s: %s; draining for %v before closing", s.n, why, wait)
			s.draining.Store(true)
			select {
			case s.kick <- struct{}{}:
			default:
			}
			select {
			case <-time.After(wait):
			case <-s.stop:
			}
		}
		s.close(sub, why)
		<-s.done
		d.mu.Lock()
		defer d.mu.Unlock()
		delete(d.retiring, s.n.addr)
		if d.stopping {
			return
		}
		for _, n := range d.cfg.neighbors {
			if n.addr == s.n.addr && d.sessions[n.addr] == nil {
				d.startSession(d.cfg, n)
			}
		}
	}()
}

// reload rereads the configuration. Health-check settings and prefixes
// change in place; neighbors that changed are drained and reconnected,
// removed ones drained and closed, new ones started. If the new file has
// an error, the running configuration stays.
func (d *daemon) reload() {
	cfg, err := loadConfig(d.path)
	if err != nil {
		log.Printf("reload failed, keeping the running configuration: %v", err)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old := d.cfg
	if cfg.localAS != old.localAS || cfg.routerID != old.routerID || cfg.grTime != old.grTime || cfg.multipath != old.multipath {
		log.Printf("reload: local-as, router-id, graceful-restart and multipath only change on restart; keeping the running configuration")
		return
	}
	d.cfg = cfg
	d.an.reload(cfg)
	if cfg.rpkiCache != old.rpkiCache {
		d.startRPKI(cfg)
	} else if d.rpki != nil {
		d.rpki.setInterest(prefixesOf(cfg))
	}
	want := map[netip.Addr]*neighbor{}
	for _, n := range cfg.neighbors {
		want[n.addr] = n
	}
	for addr, s := range d.sessions {
		switch n := want[addr]; {
		case n == nil:
			d.retire(s, 3, "neighbor removed from the configuration", cfg)
		default:
			// announce-only changes in place; anything else reconnects.
			a, b := *n, *s.n
			a.only, b.only = "", ""
			if a != b {
				d.retire(s, 6, "neighbor configuration changed", cfg)
			} else if n.only != s.onlyStr {
				only := n.onlySet()
				s.only.Store(&only)
				s.onlyStr = n.only
				log.Printf("neighbor %s: announce-only changed; updating without a reset", s.n)
				select {
				case s.kick <- struct{}{}:
				default:
				}
			}
		}
	}
	for _, n := range cfg.neighbors {
		if d.sessions[n.addr] == nil && !d.retiring[n.addr] {
			d.startSession(cfg, n)
			if n.acceptDefault {
				d.dm.cleanup(n)
			}
		}
	}
	log.Printf("reloaded %s: %d neighbors, %d prefixes", d.path, len(cfg.neighbors), len(cfg.announces))
}

// shutdown announces everything with the graceful-shutdown community for
// shutdown-delay, then closes every session.
func (d *daemon) shutdown() {
	d.an.stop()
	d.mu.Lock()
	d.stopping = true
	wait := d.cfg.shutdownWait
	d.mu.Unlock()
	if wait > 0 {
		log.Printf("announcing with the graceful-shutdown community for %v before closing", wait)
		time.Sleep(wait)
	}
	d.mu.Lock()
	var all []*session
	for s := range d.all {
		all = append(all, s)
	}
	d.mu.Unlock()
	for _, s := range all {
		s.close(2, "Sancak is shutting down")
	}
	deadline := time.After(3 * time.Second)
	for _, s := range all {
		select {
		case <-s.done:
		case <-deadline:
		}
	}
}

// hitless exits for a graceful restart (RFC 4724): sessions drop without a
// NOTIFICATION, so neighbors keep Sancak's routes for the restart time, and
// default routes stay in the kernel for the next run to take over.
func (d *daemon) hitless() {
	d.mu.Lock()
	gr := d.cfg.grTime
	d.mu.Unlock()
	if gr == 0 {
		log.Printf("graceful-restart is not configured: shutting down normally instead")
		d.shutdown()
		os.Exit(0)
	}
	marker := filepath.Join(d.stateDir, grMarker)
	if err := os.WriteFile(marker, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600); err != nil {
		log.Printf("warning: cannot write %s (%v): the next run will not keep the kernel default routes", marker, err)
	}
	d.bfd.adminDownAll() // so neighbors do not take it as a failure
	log.Printf("exiting for a graceful restart: neighbors keep our routes for up to %ds", gr)
	os.Exit(75)
}

// graceful reports whether this run follows a graceful restart, and
// removes the marker either way.
func (d *daemon) graceful(cfg *config) bool {
	marker := filepath.Join(d.stateDir, grMarker)
	b, err := os.ReadFile(marker)
	if err != nil {
		return false
	}
	os.Remove(marker)
	t, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return err == nil && cfg.grTime > 0 && time.Since(time.Unix(t, 0)) < time.Duration(cfg.grTime)*time.Second
}

func main() {
	path := flag.String("config", "/etc/sancak/sancak.conf", "configuration file")
	stateDir := flag.String("state-dir", "/run/sancak", "directory for the graceful-restart marker")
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
		printCheck(cfg)
		return
	}

	rt := &routes{cur: map[netip.Prefix]route{}}
	d := &daemon{path: *path, stateDir: *stateDir, cfg: cfg, rt: rt, an: newAnnouncer(cfg, rt),
		dm: newDefaultManager(), bfd: newBFDHub(),
		sessions: map[netip.Addr]*session{}, all: map[*session]bool{}, retiring: map[netip.Addr]bool{}}
	var defs []*neighbor
	for _, n := range cfg.neighbors {
		if n.acceptDefault {
			defs = append(defs, n)
		}
	}
	if d.graceful(cfg) {
		grRestartUntil = time.Now().Add(time.Duration(cfg.grTime) * time.Second)
		d.dm.adopt(defs)
		time.AfterFunc(time.Duration(cfg.grTime)*time.Second, d.dm.expire)
		log.Printf("graceful restart: keeping the kernel default routes until neighbors confirm them")
	} else {
		for _, n := range defs {
			d.dm.cleanup(n)
		}
	}
	d.startRPKI(cfg)
	go d.an.run()
	d.mu.Lock()
	for _, n := range cfg.neighbors {
		d.startSession(cfg, n)
	}
	d.mu.Unlock()
	log.Printf("sancak %s: AS%d, router-id %s, %d neighbors, %d prefixes", version, cfg.localAS, cfg.routerID, len(cfg.neighbors), len(cfg.announces))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGINT, syscall.SIGTERM)
	for g := range sig {
		switch g {
		case syscall.SIGHUP:
			d.reload()
		case syscall.SIGUSR1:
			d.mu.Lock()
			var all []*session
			for s := range d.all {
				all = append(all, s)
			}
			d.mu.Unlock()
			sort.Slice(all, func(i, j int) bool { return all[i].n.addr.Less(all[j].n.addr) })
			for _, s := range all {
				log.Print(s.status())
			}
			for _, l := range d.an.status() {
				log.Print(l)
			}
		case syscall.SIGUSR2:
			d.hitless()
		default:
			log.Printf("%v: shutting down", g)
			d.shutdown()
			return
		}
	}
}

func printCheck(cfg *config) {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "configuration ok: AS%d, router-id %s, %d neighbors, %d prefixes\n", cfg.localAS, cfg.routerID, len(cfg.neighbors), len(cfg.announces))
	if cfg.grTime > 0 {
		fmt.Fprintf(w, "  graceful restart, %ds\n", cfg.grTime)
	}
	if cfg.multipath {
		fmt.Fprintf(w, "  multipath default routes\n")
	}
	if cfg.rpkiCache != "" {
		strict := ""
		if cfg.rpkiStrict {
			strict = ", invalid prefixes held back (rpki-strict)"
		}
		fmt.Fprintf(w, "  RPKI origin validation against the cache at %s%s\n", cfg.rpkiCache, strict)
	}
	for _, n := range cfg.neighbors {
		extra := ""
		if n.acceptDefault {
			extra = fmt.Sprintf(", accepts a default route (table %d, metric %d)", n.defTable, n.defMetric)
		}
		if n.password != "" {
			extra += ", TCP-MD5"
		}
		if n.aoKey != "" {
			extra += ", TCP-AO " + n.aoAlg
		}
		if n.ttlSecurity {
			extra += ", TTL security"
		}
		if n.only != "" {
			extra += ", only " + n.only
		}
		if n.bfd {
			kind := "single-hop"
			if n.bfdIsMultihop(cfg.localAS) {
				kind = "multihop"
			}
			extra += fmt.Sprintf(", BFD %s %v x %d", kind, n.bfdInterval, n.bfdMult)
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
}
