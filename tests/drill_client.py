"""Client for tests/drill.py: runs inside the client namespace and keeps
asking the anycast services, logging every answer with its send time.

  python3 drill_client.py LOGFILE

DNS: TXT site.example.test at 198.51.100.53, answered "A" or "B" by the
site that got the query. NTP: a client request to 203.0.113.123.
"""
import os, socket, struct, sys, threading, time

LOG = open(sys.argv[1], "a", buffering=1)
lock = threading.Lock()


def log(line):
    with lock:
        LOG.write(line + "\n")


def dns_query(qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in "site.example.test".split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 16, 1)


def dns_site(resp, qid):
    if len(resp) < 12 or struct.unpack(">H", resp[:2])[0] != qid:
        return None
    rcode = resp[3] & 0xF
    if rcode != 0:
        return "rcode%d" % rcode
    # The TXT answer is a single one-character string at the very end.
    return resp[-1:].decode(errors="replace") if resp[-2] == 1 else "noanswer"


def dns_loop():
    qid = 1
    while True:
        qid = (qid + 1) & 0xFFFF
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.5)  # long enough for a stale answer (1.8s)
        t = time.time()
        try:
            s.sendto(dns_query(qid), ("198.51.100.53", 53))
            while True:
                r = dns_site(s.recv(1500), qid)
                if r is not None:
                    break
        except socket.timeout:
            r = "timeout"
        except OSError as e:
            r = "error:" + e.__class__.__name__
        s.close()
        log("%.3f dns %s %.0f" % (t, r, (time.time() - t) * 1000))
        time.sleep(max(0, 0.1 - (time.time() - t)))


def ntp_loop():
    while True:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        t = time.time()
        req = bytearray(48)
        req[0] = 4 << 3 | 3
        req[40:48] = os.urandom(8)
        try:
            s.sendto(req, ("203.0.113.123", 123))
            while True:
                r = s.recv(128)
                if len(r) >= 48 and r[24:32] == req[40:48]:
                    break
            r = "unsync" if r[0] >> 6 == 3 or r[1] == 0 else "ok"
        except socket.timeout:
            r = "timeout"
        except OSError as e:
            r = "error:" + e.__class__.__name__
        s.close()
        log("%.3f ntp %s" % (t, r))
        time.sleep(max(0, 0.1 - (time.time() - t)))


threading.Thread(target=dns_loop, daemon=True).start()
threading.Thread(target=ntp_loop, daemon=True).start()
while True:
    time.sleep(3600)
