"""End-to-end tests for Sancak. Run tests/lab.sh first.

usage: python3 tests/smoke.py SCRATCH_DIR /path/to/sancak /path/to/ferman

Plays a scripted BGP peer on 127.0.0.4:1179 that decodes every UPDATE
Sancak sends, misbehaves on purpose, and checks how Sancak reacts. Also
reads what BIRD (127.0.0.2) and OpenBGPD (127.0.0.3) received.
"""
import os, random, signal, socket, struct, subprocess, sys, threading, time

T, SANCAK, FERMAN = sys.argv[1], sys.argv[2], sys.argv[3]
MARKER = b'\xff' * 16
fails = 0


def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ') + label, flush=True)
    if not cond:
        fails += 1


def msg(t, body=b''):
    return MARKER + struct.pack('!HB', 19 + len(body), t) + body


def open_msg(asn=64502, hold=90):
    c = b''
    for afi in (1, 2):
        c += bytes([1, 4]) + struct.pack('!HBB', afi, 0, 1)
    c += bytes([2, 0]) + bytes([65, 4]) + struct.pack('!I', asn)
    opt = bytes([2, len(c)]) + c
    return msg(1, struct.pack('!BHH4sB', 4, asn if asn < 65536 else 23456, hold,
                              socket.inet_aton('127.0.0.4'), len(opt)) + opt)


def recvall(s, n):
    b = b''
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return b


def prefixes(b, v6):
    out, i = [], 0
    while i < len(b):
        bits = b[i]; n = (bits + 7) // 8
        raw = b[i + 1:i + 1 + n] + bytes((16 if v6 else 4) - n)
        out.append('%s/%d' % (socket.inet_ntop(socket.AF_INET6 if v6 else socket.AF_INET, raw), bits))
        i += 1 + n
    return out


def parse_update(b):
    wl = int.from_bytes(b[0:2], 'big')
    u = {'withdraw': prefixes(b[2:2 + wl], False), 'announce': [], 'attrs': {}}
    al = int.from_bytes(b[2 + wl:4 + wl], 'big')
    a = b[4 + wl:4 + wl + al]
    u['announce'] += prefixes(b[4 + wl + al:], False)
    i = 0
    while i < len(a):
        fl, ty = a[i], a[i + 1]
        if fl & 0x10:
            ln = int.from_bytes(a[i + 2:i + 4], 'big'); v = a[i + 4:i + 4 + ln]; i += 4 + ln
        else:
            ln = a[i + 2]; v = a[i + 3:i + 3 + ln]; i += 3 + ln
        at = u['attrs']
        if ty == 1: at['origin'] = v[0]
        elif ty == 2:
            asns = []
            j = 0
            while j < len(v):
                cnt = v[j + 1]; asns += [int.from_bytes(v[j + 2 + 4 * k:j + 6 + 4 * k], 'big') for k in range(cnt)]; j += 2 + 4 * cnt
            at['aspath'] = asns
        elif ty == 3: at['nexthop'] = socket.inet_ntoa(v)
        elif ty == 4: at['med'] = int.from_bytes(v, 'big')
        elif ty == 5: at['localpref'] = int.from_bytes(v, 'big')
        elif ty == 8: at['communities'] = ['%d:%d' % (int.from_bytes(v[k:k + 2], 'big'), int.from_bytes(v[k + 2:k + 4], 'big')) for k in range(0, len(v), 4)]
        elif ty == 32: at['large'] = [':'.join(str(int.from_bytes(v[k + m:k + m + 4], 'big')) for m in (0, 4, 8)) for k in range(0, len(v), 12)]
        elif ty == 14:
            nhl = v[3]; at['mp_nexthop'] = socket.inet_ntop(socket.AF_INET6, v[4:4 + nhl][:16])
            u['announce'] += prefixes(v[5 + nhl:], True)
        elif ty == 15:
            u['withdraw'] += prefixes(v[3:], True)
    return u


class FakePeer:
    """A BGP peer whose behaviour each test can change."""

    def __init__(self):
        self.asn, self.hold, self.keepalives = 64502, 90, True
        self.rib, self.events, self.conns = {}, [], 0
        self.sock = None
        self.lock = threading.Lock()
        ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(('127.0.0.4', 1179)); ls.listen(4)
        threading.Thread(target=self.accept, args=(ls,), daemon=True).start()

    def accept(self, ls):
        while True:
            s, _ = ls.accept()
            threading.Thread(target=self.serve, args=(s,), daemon=True).start()

    def log(self, *ev):
        with self.lock:
            self.events.append((time.time(),) + ev)

    def serve(self, s):
        try:
            t, body = self.read(s)
            peer_as = struct.unpack('!H', body[1:3])[0]
            s.sendall(open_msg(self.asn, self.hold) + msg(4))
            with self.lock:
                self.sock, self.rib, self.conns = s, {}, self.conns + 1
            self.log('open', peer_as, body)
            if self.keepalives:
                threading.Thread(target=self.ka, args=(s,), daemon=True).start()
            while True:
                t, body = self.read(s)
                if t == 2 and body == bytes(4):
                    self.log('eor')
                elif t == 2:
                    u = parse_update(body)
                    with self.lock:
                        for p in u['withdraw']:
                            self.rib.pop(p, None)
                        for p in u['announce']:
                            self.rib[p] = u['attrs']
                    self.log('update', u)
                elif t == 3:
                    self.log('notification', body[0], body[1], body[2:])
                    self.drop(s)
                    return
        except (EOFError, OSError):
            self.drop(s)
            self.log('closed')

    def drop(self, s):
        with self.lock:
            if self.sock is s:
                self.rib = {}

    def read(self, s):
        h = recvall(s, 19)
        ln, t = struct.unpack('!HB', h[16:])
        return t, recvall(s, ln - 19)

    def ka(self, s):
        while True:
            time.sleep(2)
            try:
                s.sendall(msg(4))
            except OSError:
                return

    def send(self, b):
        with self.lock:
            s = self.sock
        s.sendall(b)

    def since(self, t0, kind):
        with self.lock:
            return [e for e in self.events if e[0] >= t0 and e[1] == kind]

    def snapshot(self):
        with self.lock:
            return dict(self.rib)


def upd4(announce=(), withdraw=(), nh='127.0.0.4'):
    def enc(ps):
        out = b''
        for p in ps:
            a, l = p.split('/'); l = int(l)
            out += bytes([l]) + socket.inet_aton(a)[:(l + 7) // 8]
        return out
    w = enc(withdraw)
    attrs = b''
    if announce:
        attrs = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack('!I', 64502) + bytes([0x40, 3, 4]) + socket.inet_aton(nh)
    return msg(2, struct.pack('!H', len(w)) + w + struct.pack('!H', len(attrs)) + attrs + enc(announce))


def table100():
    return subprocess.run(['ip', 'route', 'show', 'table', '100'], capture_output=True, text=True).stdout


def wait(pred, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


ALL = {'198.51.100.0/24', '2001:db8:53::/48', '203.0.113.0/24', '192.0.2.0/24'}
fp = FakePeer()
logf = open(os.path.join(T, 'sancak.log'), 'w')
SK = [SANCAK, '-config', os.path.join(T, 'sancak.conf'), '-state-dir', T]
sk = subprocess.Popen(SK, stdout=logf, stderr=logf)

# --- announcements and their attributes
ok('all four prefixes announced to the scripted peer', wait(lambda: set(fp.snapshot()) == ALL, 20))
rib = fp.snapshot()
op = fp.since(0, 'open')[0]
ok('OPEN carries AS64512 and the router-id', op[2] == 64512 and op[3][5:9] == socket.inet_aton('192.0.2.1'))
a = rib.get('198.51.100.0/24', {})
ok('IPv4: AS path, next hop, origin IGP', a.get('aspath') == [64512] and a.get('nexthop') == '127.0.0.1' and a.get('origin') == 0)
ok('IPv4: community and large community', a.get('communities') == ['64512:53'] and a.get('large') == ['64512:1:53'])
a = rib.get('203.0.113.0/24', {})
ok('prepend 2 and MED 50', a.get('aspath') == [64512] * 3 and a.get('med') == 50)
a = rib.get('2001:db8:53::/48', {})
ok('IPv6 over MP-BGP with the configured next hop', a.get('mp_nexthop') == '2001:db8:ffff::1' and a.get('aspath') == [64512])
ok('End-of-RIB follows the first announcements', wait(lambda: fp.since(0, 'eor'), 5))
gr = bytes([64, 10, 0, 30, 0, 1, 1, 0x80, 0, 2, 1, 0x80])
ok('OPEN offers graceful restart: 30s, IPv4 and IPv6 with forwarding kept', gr in op[3])
ok('static prefix has no extra attributes', 'communities' not in rib.get('192.0.2.0/24', {'communities': 1}))

# --- the real daemons
bird = subprocess.run(['birdc', '-s', os.path.join(T, 'bird.ctl'), 'show', 'route', 'all', 'protocol', 'sancak'], capture_output=True, text=True).stdout
ok('BIRD session is up over TCP-MD5 and has all four routes',
   all(p in bird for p in ALL) and 'BGP.as_path: 64512' in bird)
ok('BIRD sees the community and large community', '(64512,53)' in bird and '(64512, 1, 53)' in bird)
bgpd = subprocess.run(['bgpctl', '-s', os.path.join(T, 'bgpd.sock'), 'show', 'rib'], capture_output=True, text=True).stdout
ok('OpenBGPD has all four routes', all(p in bgpd for p in ALL))
ok('OpenBGPD sees the prepended path', '64512 64512 64512' in bgpd)

# --- accept-default: only a default route, only from the neighbor itself.
# In this lab the kernel refuses loopback gateways, so a correct attempt shows
# up as "cannot install ... invalid argument". The safety rules are real.
def slog():
    return open(os.path.join(T, 'sancak.log')).read()
ok('stale default route from an earlier run removed at startup',
   wait(lambda: 'left in table 100 metric 20 by an earlier run' in slog(), 5) and '10.250.0.9' not in table100())
ok('BIRD default route accepted and handed to the kernel',
   wait(lambda: 'cannot install default route (table 100 metric 20): invalid argument' in slog(), 10))
# (the never-replace rule is tested against the kernel in main_test.go: here
# the kernel rejects the loopback gateway before it looks for an existing route)
fp.send(upd4(withdraw=['0.0.0.0/0']))
fp.send(upd4(announce=['0.0.0.0/0']))
ok('scripted peer default accepted with next hop 127.0.0.4',
   wait(lambda: 'cannot install default route (table 100 metric 30): invalid argument' in slog(), 3))
time.sleep(0.5)
n0 = slog().count('cannot install')
fp.send(upd4(announce=['10.0.0.0/8', '0.0.0.0/0'], nh='6.6.6.6'))
ok('default with a foreign next hop refused', wait(lambda: 'refused a default route with next hop 6.6.6.6' in slog(), 3))
time.sleep(0.5)
ok('other prefixes never reach the kernel', '10.0.0.0' not in slog() and '10.0.0.0/8' not in subprocess.run(['ip', 'route', 'show', 'table', 'all'], capture_output=True, text=True).stdout and slog().count('cannot install') == n0)
fp.send(msg(2, struct.pack('!H', 0) + struct.pack('!H', 40) + bytes(5)))
ok('malformed UPDATE: default dropped to be safe, session kept',
   wait(lambda: 'malformed UPDATE; removing its default route to be safe' in slog(), 3) and set(fp.snapshot()) == ALL)

# --- health checks drive withdrawals
fpid = int(open(os.path.join(T, 'ferman.pid')).read())
os.kill(fpid, signal.SIGTERM); t0 = time.time()
ok('DNS down: both DNS prefixes withdrawn',
   wait(lambda: not ({'198.51.100.0/24', '2001:db8:53::/48'} & set(fp.snapshot())), 5))
ok('withdrawn in under 3 seconds (fall 2 x 500ms checks)', time.time() - t0 < 3)
ok('NTP and static prefixes stay up', {'203.0.113.0/24', '192.0.2.0/24'} <= set(fp.snapshot()))
time.sleep(0.5)
bird = subprocess.run(['birdc', '-s', os.path.join(T, 'bird.ctl'), 'show', 'route', 'protocol', 'sancak'], capture_output=True, text=True).stdout
ok('BIRD dropped the DNS prefixes too', '198.51.100.0/24' not in bird and '203.0.113.0/24' in bird)
fer = subprocess.Popen([FERMAN, '-listen', '127.0.0.53:5353', '-zones', os.path.join(T, 'zones')], stderr=subprocess.DEVNULL)
ok('DNS back: prefixes announced again', wait(lambda: set(fp.snapshot()) == ALL, 5))

# --- route refresh
t0 = time.time(); fp.send(msg(5, struct.pack('!HBB', 1, 0, 1)))
ok('ROUTE-REFRESH resends the IPv4 routes',
   wait(lambda: len([e for e in fp.since(t0, 'update') if e[2]['announce']]) >= 3, 3))

# --- drain with graceful shutdown
t0 = time.time(); open(os.path.join(T, 'drain'), 'w').close()
ok('drain: routes re-sent with GRACEFUL_SHUTDOWN 65535:0',
   wait(lambda: all('65535:0' in v.get('communities', []) for v in fp.snapshot().values()) and fp.snapshot(), 3))
ok('drain: everything withdrawn after the 2s shutdown delay', wait(lambda: not fp.snapshot(), 5) and time.time() - t0 >= 2)
os.remove(os.path.join(T, 'drain'))
ok('drain lifted: all prefixes return without the community',
   wait(lambda: set(fp.snapshot()) == ALL and not any('65535:0' in v.get('communities', []) for v in fp.snapshot().values()), 5))

# --- received routes are ignored, junk inside UPDATEs is harmless
t0 = time.time()
fp.send(msg(2, struct.pack('!H', 0) + struct.pack('!H', 0) + bytes([8, 10])))  # announce 10.0.0.0/8, no attributes
for _ in range(2000):
    fp.send(msg(2, os.urandom(random.randint(4, 300))))
time.sleep(1.5)
ok('2000 malformed UPDATEs ignored, session stays up', not fp.since(t0, 'notification') and set(fp.snapshot()) == ALL)

# --- protocol errors end the session with the right notification, then it reconnects
def error_case(label, data, code, sub, timeout=3):
    t0 = time.time(); conns = fp.conns
    fp.send(data)
    ok(label, wait(lambda: any(e[2] == code and e[3] == sub for e in fp.since(t0, 'notification')), timeout))
    return conns

c = error_case('bad marker -> notification 1/1', b'\x00' * 16 + struct.pack('!HB', 19, 4), 1, 1)
ok('reconnects and re-announces after an error', wait(lambda: fp.conns > c and set(fp.snapshot()) == ALL, 15))
c = error_case('unknown message type -> notification 1/3', msg(9), 1, 3)
ok('reconnects again', wait(lambda: fp.conns > c and set(fp.snapshot()) == ALL, 25))
c = error_case('message longer than 4096 bytes -> notification 1/2', MARKER + struct.pack('!HB', 5000, 2), 1, 2)

# --- wrong peer AS
fp.asn = 64999
ok('peer with the wrong AS -> notification 2/2', wait(lambda: any(e[2] == 2 and e[3] == 2 for e in fp.since(time.time() - 1, 'notification')), 50))
fp.asn = 64502

# --- hold timer
fp.hold, fp.keepalives = 3, False
t0 = time.time(); c = fp.conns
ok('silent peer with hold time 3 -> notification 4/0',
   wait(lambda: any(e[2] == 4 for e in fp.since(t0, 'notification')), 100))
ok('hold timer fired about 3 seconds after the session came up',
   any(2 <= n[0] - o[0] <= 5 for o in fp.since(t0, 'open') for n in fp.since(t0, 'notification') if n[2] == 4))
fp.hold, fp.keepalives = 90, True

c = fp.conns
ok('session recovers', wait(lambda: fp.conns > c and set(fp.snapshot()) == ALL, 200))

def birdc(*a):
    return subprocess.run(['birdc', '-s', os.path.join(T, 'bird.ctl')] + list(a), capture_output=True, text=True).stdout
# --- IPv6 transport: BIRD over fd00:5a::2, TCP-MD5, multihop BFD
V6 = os.path.exists(os.path.join(T, "ipv6"))
if not V6:
    print("SKIP IPv6 transport checks: this kernel has no IPv6", flush=True)
else:
    def bird6():
        return birdc('show', 'route', 'all', 'protocol', 'sancak6')
    ok('IPv6 session up over TCP-MD5; BIRD has the IPv6 prefix with our address as next hop',
       wait(lambda: '2001:db8:53::/48' in bird6() and 'fd00:5a::1' in bird6(), 20))
    ok('IPv4 prefixes are not sent over the IPv6-only session', '198.51.100.0/24' not in bird6())
    ok('BFD over IPv6 is up', wait(lambda: 'neighbor fd00:5a::2 (bird6): BFD up' in slog(), 10))
    ok('IPv6 default route from BIRD handed to the kernel',
       wait(lambda: 'default route' in slog().split('neighbor fd00:5a::2 (bird6): established')[-1], 10))

# --- BFD with BIRD (multihop, 100ms x 3)
def birdc(*a):
    return subprocess.run(['birdc', '-s', os.path.join(T, 'bird.ctl')] + list(a), capture_output=True, text=True).stdout
def bird_has_all():
    out = birdc('show', 'route', 'protocol', 'sancak')
    return all(p in out for p in ALL)
ok('BFD session with BIRD is up', wait(lambda: 'Up' in birdc('show', 'bfd', 'sessions') and 'neighbor 127.0.0.2 (bird): BFD up' in slog(), 10))
bpid = int(open(os.path.join(T, 'bird.pid')).read())
os.kill(bpid, signal.SIGSTOP); t0 = time.time()
ok('BIRD frozen: BFD notices within a second', wait(lambda: 'BFD down (control detection time expired)' in slog(), 3) and time.time() - t0 < 1.5)
ok('and the BGP session is closed at once', wait(lambda: 'BFD session went down' in slog(), 2))
ok('BFD over IPv6 noticed it too', not V6 or wait(lambda: 'neighbor fd00:5a::2 (bird6): BFD down (control detection time expired)' in slog(), 3))
os.kill(bpid, signal.SIGCONT)
ok('BIRD back: BGP and BFD come up again', wait(lambda: slog().count('neighbor 127.0.0.2 (bird): BFD up') >= 2 and bird_has_all(), 60))
ok('the IPv6 session and its BFD come back too', not V6 or wait(lambda: slog().count('neighbor fd00:5a::2 (bird6): BFD up') >= 2 and '2001:db8:53::/48' in birdc('show', 'route', 'protocol', 'sancak6'), 60))

# --- reload: add a prefix, drain a removed one, keep sessions up
conf = os.path.join(T, 'sancak.conf'); orig = open(conf).read()
c = fp.conns
open(conf, 'w').write(orig.replace('announce 192.0.2.0/24', 'announce 192.0.2.128/25'))
t0 = time.time(); sk.send_signal(signal.SIGHUP)
NEW = ALL - {'192.0.2.0/24'} | {'192.0.2.128/25'}
ok('SIGHUP: new prefix announced', wait(lambda: '192.0.2.128/25' in fp.snapshot(), 3))
ok('removed prefix carries GRACEFUL_SHUTDOWN first', '65535:0' in fp.snapshot().get('192.0.2.0/24', {}).get('communities', []))
ok('then withdrawn after the shutdown delay', wait(lambda: set(fp.snapshot()) == NEW, 6) and time.time() - t0 >= 2)
ok('no session was reset by the reload', fp.conns == c and not fp.since(t0, 'notification'))
open(conf, 'w').write(orig.replace('announce 192.0.2.0/24', 'announce 192.0.2.0/33'))
sk.send_signal(signal.SIGHUP); time.sleep(1)
ok('broken config on reload: rejected, still running', 'reload failed, keeping the running configuration' in slog() and sk.poll() is None and set(fp.snapshot()) == NEW)
open(conf, 'w').write(orig.replace('hold-time 30', 'hold-time 31'))
t0 = time.time(); sk.send_signal(signal.SIGHUP)
ok('changed neighbor: drained, then Cease 6/6, then reconnected with the new settings',
   wait(lambda: any(e[2] == 6 and e[3] == 6 for e in fp.since(t0, 'notification')), 6) and time.time() - t0 >= 2
   and wait(lambda: fp.conns > c and set(fp.snapshot()) == ALL, 15))
ok('the unchanged BIRD session stayed up', 'neighbor removed' not in slog() and bird_has_all())

# --- announce-only: changed by reload, without a session reset
c = fp.conns; t0 = time.time(); cur = open(conf).read()
open(conf, 'w').write(cur.replace('    description fakepeer', '    description fakepeer\n    announce-only 198.51.100.0/24 192.0.2.0/24'))
sk.send_signal(signal.SIGHUP)
ok('announce-only on reload: the other prefixes are withdrawn from that neighbor',
   wait(lambda: set(fp.snapshot()) == {'198.51.100.0/24', '192.0.2.0/24'}, 5))
ok('announce-only did not reset the session', fp.conns == c and not fp.since(t0, 'notification'))
ok('other neighbors still get everything', bird_has_all())
open(conf, 'w').write(cur)
sk.send_signal(signal.SIGHUP)
ok('announce-only removed: everything is announced again', wait(lambda: set(fp.snapshot()) == ALL, 5) and fp.conns == c)

# --- graceful restart (SIGUSR2): neighbors keep the routes, nothing flaps
t0 = time.time(); c = fp.conns
sk.send_signal(signal.SIGUSR2)
ok('SIGUSR2: exits with status 75', sk.wait(5) == 75)
ok('no NOTIFICATION sent, the TCP session just closed', not fp.since(t0, 'notification'))
time.sleep(1)
out = birdc('show', 'route', 'protocol', 'sancak')
ok('BIRD keeps every route while Sancak is away', bird_has_all())
ok('BIRD holds the session in graceful restart', 'stale' in birdc('show', 'route', 'all', 'protocol', 'sancak').lower() or 'restart' in birdc('show', 'protocols', 'all', 'sancak').lower())
sk = subprocess.Popen(SK, stdout=logf, stderr=logf)
ok('restarted: OPEN has the restart bit', wait(lambda: fp.conns > c, 15) and bytes([64, 10, 0x80, 30]) in fp.since(t0, 'open')[-1][3])
ok('graceful restart noticed at startup', 'graceful restart: keeping the kernel default routes' in slog())
ok('routes and End-of-RIB sent again', wait(lambda: set(fp.snapshot()) == ALL and fp.since(t0, 'eor'), 15))
ok('BIRD: session re-established with nothing lost', wait(lambda: 'Established' in birdc('show', 'protocols', 'sancak') and bird_has_all(), 20))

# --- still alive, then graceful stop
ok('process survived every test', sk.poll() is None)
t0 = time.time(); sk.send_signal(signal.SIGTERM)
ok('SIGTERM: graceful-shutdown community first',
   wait(lambda: fp.snapshot() and all('65535:0' in v.get('communities', []) for v in fp.snapshot().values()), 3))
ok('then Cease/Administrative Shutdown with a reason',
   wait(lambda: any(e[2] == 6 and e[3] == 2 and b'shutting down' in e[4] for e in fp.since(t0, 'notification')), 6))
ok('process exits cleanly', sk.wait(5) == 0)
ok('nothing left in table 100 on exit', 'proto bgp' not in table100())
fer.terminate()
print('FAILS', fails)
