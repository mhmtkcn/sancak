"""Outage drill: two anycast sites, one router, real failures.

  python3 tests/drill.py BINDIR      (run as root; tests/drill.sh builds BINDIR)

Builds, in network namespaces on this machine:

  ref     NTP reference (Zamantp, stratum 1)     10.253.9.2
  router  BIRD 2, AS64500, forwards packets      10.253.{1,2,3,9}.1
  site A  Sancak + Peyk + Ferman + Zamantp       10.253.1.2  (preferred)
  site B  the same, announcing with one prepend  10.253.2.2
  client  asks the anycast addresses all along   10.253.3.2

Both sites announce 198.51.100.0/24 (Peyk DNS at 198.51.100.53, which
forwards example.test to the site's own Ferman) and 203.0.113.0/24
(Zamantp at 203.0.113.123, checked against the reference). The router
sends each prefix to the best site; the client sees which one answers.
Then things break, one at a time, and the drill measures how long the
router takes to move traffic and how many client queries were lost.
"""
import os, shutil, signal, subprocess, sys, tempfile, time

BIN = os.path.abspath(sys.argv[1])
T = tempfile.mkdtemp(prefix="sancak-drill-")
TAG = "d%d" % (os.getpid() % 100000)  # namespace and interface prefix
NS = {k: "%s-%s" % (TAG, k) for k in ("r", "a", "b", "c", "ref")}
procs = {}
FAILS = []
RESULTS = []


def sh(*cmd, check=True, quiet=False):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("%s: %s" % (" ".join(cmd), r.stderr.strip()))
    return r.stdout


def nsx(ns, *cmd, **kw):
    return sh("ip", "netns", "exec", NS[ns], *cmd, **kw)


def start(name, ns, *cmd):
    log = open(os.path.join(T, name + ".log"), "a")
    procs[name] = subprocess.Popen(["ip", "netns", "exec", NS[ns], *cmd], stdout=log, stderr=subprocess.STDOUT)


def stop(name, sig=signal.SIGTERM):
    p = procs.pop(name, None)
    if p and p.poll() is None:
        p.send_signal(sig)
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def cleanup():
    for n in list(procs):
        stop(n, signal.SIGKILL)
    for ns in NS.values():
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)


def ok(name, cond, detail=""):
    print("%s %s%s" % ("PASS" if cond else "FAIL", name, " (%s)" % detail if detail else ""), flush=True)
    if not cond:
        FAILS.append(name)


# ------------------------------------------------------------ topology

SITE = {"a": ("10.253.1.1", "10.253.1.2"), "b": ("10.253.2.1", "10.253.2.2"),
        "c": ("10.253.3.1", "10.253.3.2"), "ref": ("10.253.9.1", "10.253.9.2")}


def build_topology():
    for ns in NS.values():
        sh("ip", "netns", "add", ns)
    for ns in NS:
        nsx(ns, "ip", "link", "set", "lo", "up")
        nsx(ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0")
    nsx("r", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    for k, (rip, lip) in SITE.items():
        ra, la = "%s%sr" % (TAG, k), "%s%sl" % (TAG, k)
        sh("ip", "link", "add", ra, "type", "veth", "peer", "name", la)
        sh("ip", "link", "set", ra, "netns", NS["r"])
        sh("ip", "link", "set", la, "netns", NS[k])
        nsx("r", "ip", "addr", "add", rip + "/30", "dev", ra)
        nsx("r", "ip", "link", "set", ra, "up")
        nsx(k, "ip", "addr", "add", lip + "/30", "dev", la)
        nsx(k, "ip", "link", "set", la, "up")
        nsx(k, "ip", "route", "add", "default", "via", rip)
    for k in "ab":
        for a in ("198.51.100.53/32", "203.0.113.123/32", "10.254.0.53/32"):
            nsx(k, "ip", "addr", "add", a, "dev", "lo")


def link(k):
    return "%s%sl" % (TAG, k)


# ------------------------------------------------------------ services

def write(path, text):
    with open(path, "w") as f:
        f.write(text)


def start_bird():
    sock = os.path.join(T, "bird.ctl")
    conf = """
router id 10.253.0.1;
log "%s/bird.events" all;
protocol device { scan time 1; }
protocol kernel { ipv4 { export where source = RTS_BGP; }; }
protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }
# BIRD's default error wait time (60s, doubling to 300s) keeps a neighbor
# down that long after any session error; a site that comes back would sit
# idle. Shortened here, and worth shortening on real routers too.
template bgp site { local as 64500; passive on; bfd on; error wait time 1, 10;
    ipv4 { import all; export none; }; }
protocol bgp siteA from site { neighbor 10.253.1.2 as 64512; source address 10.253.1.1; }
protocol bgp siteB from site { neighbor 10.253.2.2 as 64512; source address 10.253.2.1; }
""" % T
    write(os.path.join(T, "bird.conf"), conf)
    start("bird", "r", "bird", "-f", "-c", os.path.join(T, "bird.conf"), "-s", sock, "-P", os.path.join(T, "bird.pid"))
    return sock


def birdc(*args):
    return nsx("r", "birdc", "-s", os.path.join(T, "bird.ctl"), *args, check=False)


def start_ferman(k):
    d = os.path.join(T, "zones-" + k)
    os.makedirs(d, exist_ok=True)
    write(os.path.join(d, "example.test.zone"), """$TTL 1
@ SOA ns hostmaster 1 3600 900 604800 1
@ NS ns
ns A 10.254.0.53
health A 192.0.2.53
site TXT "%s"
""" % k.upper())
    start("ferman-" + k, k, os.path.join(BIN, "ferman"), "-listen", "10.254.0.53:53", "-zones", d, "-rrl", "0", "-nsid", "site-" + k)


def start_peyk(k):
    start("peyk-" + k, k, os.path.join(BIN, "peyk"), "-listen", "198.51.100.53:53", "-allow", "10.0.0.0/8",
          "-allow", "198.51.100.53/32", "-forward", "example.test=10.254.0.53", "-stale", "1h")


def start_zamantp(k):
    start("zamantp-" + k, k, os.path.join(BIN, "zamantp"), "-listen", "203.0.113.123:123", "-upstream", "10.253.9.2",
          "-poll", "1s", "-trust-clock", "-rate", "0")


def start_sancak(k):
    rip, lip = SITE[k]
    pre = "\n    prepend 1" if k == "b" else ""
    conf = """local-as 64512
router-id %s
check-interval 500ms
check-timeout 450ms
rise 2
fall 3
neighbor %s {
    remote-as 64500
    local-address %s
    accept-default no
    bfd yes
    bfd-interval 100ms
    bfd-multiplier 3
}
announce 198.51.100.0/24 {
    check dns 198.51.100.53 health.example.test%s
}
announce 203.0.113.0/24 {
    check ntp 203.0.113.123%s
}
""" % (lip, rip, lip, pre, pre)
    path = os.path.join(T, "sancak-%s.conf" % k)
    write(path, conf)
    sd = os.path.join(T, "state-" + k)
    os.makedirs(sd, exist_ok=True)
    start("sancak-" + k, k, os.path.join(BIN, "sancak"), "-config", path, "-state-dir", sd)


def start_site(k):
    start_ferman(k)
    start_peyk(k)
    start_zamantp(k)
    start_sancak(k)


# ------------------------------------------------------------ measuring

ADDR = {"dns": "198.51.100.53", "ntp": "203.0.113.123"}


def via(svc):
    out = sh("ip", "-n", NS["r"], "route", "get", ADDR[svc], check=False)
    if "10.253.1.2" in out:
        return "A"
    if "10.253.2.2" in out:
        return "B"
    return None


def wait_until(cond, timeout):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if cond():
            return time.time() - t0
        time.sleep(0.02)
    return None


def client_window(t0, t1):
    """Client results sent between t0 and t1, by service."""
    out = {"dns": [], "ntp": []}
    with open(os.path.join(T, "client.out")) as f:
        for line in f:
            p = line.split()
            if len(p) >= 3 and t0 <= float(p[0]) <= t1:
                out[p[1]].append(p[2])
    return out


def summarize(results):
    c = {}
    for r in results:
        c[r] = c.get(r, 0) + 1
    return ", ".join("%s %d" % kv for kv in sorted(c.items()))


def record(scenario, what, secs, lost, total):
    RESULTS.append((scenario, what, secs, lost, total))


def fmt(s):
    return "%.2fs" % s if s is not None else "never"


# ------------------------------------------------------------ scenarios

def baseline():
    t = wait_until(lambda: via("dns") == "A" and via("ntp") == "A", 90)
    ok("baseline: both prefixes reach site A (B is the backup, one prepend)", t is not None,
       "dns via %s, ntp via %s" % (via("dns"), via("ntp")))
    # Both sites announce; BIRD has a backup path ready.
    bfd = wait_until(lambda: birdc("show", "bfd", "sessions").count(" Up ") >= 2, 15)
    ok("baseline: BFD up between the router and both sites", bfd is not None, birdc("show", "bfd", "sessions").strip().splitlines()[-1] if bfd is None else "")
    rt = birdc("show", "route", "for", "198.51.100.53", "all")
    ok("baseline: BIRD holds both paths for the DNS prefix", rt.count("10.253.1.2") >= 1 and rt.count("10.253.2.2") >= 1)
    time.sleep(2)
    w = client_window(time.time() - 1.5, time.time())
    ok("baseline: client gets DNS from site A and synced NTP", w["dns"] and all(x == "A" for x in w["dns"]) and w["ntp"] and all(x == "ok" for x in w["ntp"]),
       "dns: %s; ntp: %s" % (summarize(w["dns"]), summarize(w["ntp"])))


def scenario_service_dies():
    name = "Peyk (DNS) dies at site A"
    print("\n== " + name, flush=True)
    t0 = time.time()
    stop("peyk-a", signal.SIGKILL)
    d = wait_until(lambda: via("dns") == "B", 20)
    ok("DNS prefix moves to site B", d is not None, fmt(d))
    ok("NTP prefix stays at site A", via("ntp") == "A")
    time.sleep(1.5)
    w = client_window(t0, time.time())
    lost = sum(1 for x in w["dns"] if x not in ("A", "B"))
    record(name, "DNS to site B", d, lost, len(w["dns"]))
    ok("client DNS answered by B after the move", w["dns"][-3:] == ["B"] * 3, summarize(w["dns"]))
    t1 = time.time()
    start_peyk("a")
    r = wait_until(lambda: via("dns") == "A", 30)
    ok("Peyk back: DNS prefix returns to site A", r is not None, fmt(r))
    time.sleep(1)
    w = client_window(t1, time.time())
    record(name + " (recovery)", "DNS back to A", r, sum(1 for x in w["dns"] if x not in ("A", "B")), len(w["dns"]))


def scenario_authority_dies():
    name = "Ferman (Peyk's authority) dies at site A"
    print("\n== " + name, flush=True)
    t0 = time.time()
    stop("ferman-a", signal.SIGKILL)
    time.sleep(10)  # well past the 1s TTL: only stale answers are left
    w = client_window(t0 + 2, time.time())
    answered = [x for x in w["dns"] if x in ("A", "B")]
    lost = len(w["dns"]) - len(answered)
    stale_a = sum(1 for x in answered if x == "A")
    record(name, "served stale from A" if via("dns") == "A" else "moved to B", None, lost, len(w["dns"]))
    ok("serve-stale: clients keep getting answers", lost == 0 and len(answered) > 0, summarize(w["dns"]))
    ok("the answers still come from site A (stale), the site was not withdrawn", stale_a == len(answered) and via("dns") == "A",
       "dns via %s, %d of %d from A" % (via("dns"), stale_a, len(answered)))
    start_ferman("a")
    time.sleep(3)


def scenario_ntp_upstream_lost():
    name = "Zamantp at site A loses its upstream"
    print("\n== " + name, flush=True)
    nsx("a", "ip", "route", "add", "blackhole", "10.253.9.2/32")
    t0 = time.time()
    d = wait_until(lambda: via("ntp") == "B", 40)
    ok("Zamantp stops vouching, NTP prefix moves to site B", d is not None,
       fmt(d) + " (Zamantp gives up on an upstream after 4 polls + 5s, then Sancak's checks fail)")
    ok("DNS prefix stays at site A", via("dns") == "A")
    time.sleep(1.5)
    w = client_window(t0, time.time())
    bad = sum(1 for x in w["ntp"] if x != "ok")
    record(name, "NTP to site B", d, bad, len(w["ntp"]))
    ok("no NTP query went unanswered during the switch", w["ntp"].count("timeout") == 0,
       summarize(w["ntp"]) + "; 'unsync' answers carry leap 3 and are discarded by clients")
    t1 = time.time()
    nsx("a", "ip", "route", "del", "blackhole", "10.253.9.2/32")
    r = wait_until(lambda: via("ntp") == "A", 40)
    ok("upstream back: NTP prefix returns to site A", r is not None, fmt(r))
    w = client_window(t1, time.time())
    record(name + " (recovery)", "NTP back to A", r, sum(1 for x in w["ntp"] if x != "ok"), len(w["ntp"]))


def scenario_site_dark():
    # Silent death: the link stays up (as behind a switch or a dead line
    # card), but nothing gets in or out of site A. Only BFD can tell.
    name = "Site A goes dark (silent: link up, no packets)"
    print("\n== " + name, flush=True)
    t0 = time.time()
    nsx("a", "iptables", "-I", "INPUT", "-j", "DROP")
    nsx("a", "iptables", "-I", "OUTPUT", "-j", "DROP")
    d = wait_until(lambda: via("dns") == "B" and via("ntp") == "B", 120)
    ok("BFD: both prefixes move to site B in well under a second", d is not None and d < 1, fmt(d) + " (BFD 100ms x 3)")
    time.sleep(3.5)
    w = client_window(t0, time.time())
    lost = sum(1 for x in w["dns"] if x not in ("A", "B")) + sum(1 for x in w["ntp"] if x != "ok")
    record(name, "all to site B", d, lost, len(w["dns"]) + len(w["ntp"]))
    ok("client served by site B", w["dns"][-3:] == ["B"] * 3 and w["ntp"][-3:] == ["ok"] * 3,
       "dns: %s; ntp: %s" % (summarize(w["dns"]), summarize(w["ntp"])))
    ok("BIRD took siteA down because of BFD", "BFD session down" in birdc("show", "protocols", "all", "siteA"),
       birdc("show", "protocols", "siteA").strip().splitlines()[-1])
    t1 = time.time()
    nsx("a", "iptables", "-F")
    r = wait_until(lambda: via("dns") == "A" and via("ntp") == "A", 90)
    ok("link back: site A takes its traffic back", r is not None, fmt(r))
    w = client_window(t1, time.time())
    record(name + " (recovery)", "all back to A", r,
           sum(1 for x in w["dns"] if x not in ("A", "B")) + sum(1 for x in w["ntp"] if x != "ok"), len(w["dns"]) + len(w["ntp"]))


def scenario_sancak_crash():
    name = "Sancak crashes at site A (kill -9)"
    print("\n== " + name, flush=True)
    t0 = time.time()
    stop("sancak-a", signal.SIGKILL)
    d = wait_until(lambda: via("dns") == "B" and via("ntp") == "B", 30)
    ok("session gone: both prefixes move to site B", d is not None, fmt(d))
    time.sleep(3.5)
    w = client_window(t0, time.time())
    lost = sum(1 for x in w["dns"] if x not in ("A", "B")) + sum(1 for x in w["ntp"] if x != "ok")
    record(name, "all to site B", d, lost, len(w["dns"]) + len(w["ntp"]))
    before = (via("dns"), via("ntp"))
    t1 = time.time()
    start_sancak("a")
    r = wait_until(lambda: via("dns") == "A" and via("ntp") == "A", 60)
    ok("still on site B while Sancak is down", before == ("B", "B"), "dns via %s, ntp via %s" % before)
    ok("Sancak restarted: site A back", r is not None, fmt(r))
    w = client_window(t1, time.time())
    record(name + " (recovery)", "all back to A", r,
           sum(1 for x in w["dns"] if x not in ("A", "B")) + sum(1 for x in w["ntp"] if x != "ok"), len(w["dns"]) + len(w["ntp"]))


def main():
    if os.geteuid() != 0:
        sys.exit("run as root")
    for tool in ("bird", "birdc", "ip"):
        if subprocess.run(["sh", "-c", "command -v " + tool], capture_output=True).returncode:
            sys.exit("needs %s" % tool)
    try:
        build_topology()
        start("ref", "ref", os.path.join(BIN, "zamantp"), "-listen", "10.253.9.2:123", "-trust-clock",
              "-stratum", "1", "-refid", "GPS", "-rate", "0")
        start_bird()
        time.sleep(0.5)
        start_site("a")
        start_site("b")
        start("client", "c", sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "drill_client.py"),
              os.path.join(T, "client.out"))
        baseline()
        scenario_service_dies()
        scenario_authority_dies()
        scenario_ntp_upstream_lost()
        scenario_site_dark()
        scenario_sancak_crash()
    finally:
        print("\n%-58s %-20s %7s  %s" % ("scenario", "outcome", "time", "client queries lost or unusable"))
        for sc, what, secs, lost, total in RESULTS:
            print("%-58s %-20s %7s  %d of %d" % (sc, what, fmt(secs) if secs is not None else "-", lost, total))
        print("\nIPv6: not exercised (this kernel has no IPv6)" if not os.path.exists("/proc/net/if_inet6") else "")
        cleanup()
        if FAILS:
            print("logs in", T)
        else:
            shutil.rmtree(T, ignore_errors=True)
    print("FAILS %d" % len(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
