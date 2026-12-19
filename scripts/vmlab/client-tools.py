#!/usr/bin/env python3
"""Tools that run on the client machine of the lab (p6-ops 11.6). Python 3 standard library only, because the machine
has no route out and nothing may be installed in it.

  client-tools.py scan ADDR...                       a TCP connect to every port of each address (T-005)
  client-tools.py query PROTO SERVER NAME [options]  one A query over plain, dot or doh; prints RCODE<TAB>FIRST_A
  client-tools.py l13 SERVER ZONE                    the end-to-end case of SC 8a.11 L13 (flood and the named queries)

DoQ and DoH3 need QUIC, which the standard library has not; the lab release carries ctrlz-probe for those two.
"""
import concurrent.futures
import http.client
import os
import random
import socket
import ssl
import struct
import sys
import threading
import time

RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def build_query(name, qtype=1):
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def skip_name(b, off):
    while True:
        n = b[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def parse_answer(b):
    """Returns (rcode name, number of answers, first A record or '-')."""
    flags, qd, an = struct.unpack(">HHH", b[2:8])
    off = 12
    for _ in range(qd):
        off = skip_name(b, off) + 4
    first = "-"
    for _ in range(an):
        off = skip_name(b, off)
        typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", b[off:off + 10])
        off += 10
        if typ == 1 and rdlen == 4 and first == "-":
            first = socket.inet_ntoa(b[off:off + 4])
        off += rdlen
    return RCODES.get(flags & 0xF, "RCODE%d" % (flags & 0xF)), an, first


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def stream_query(s, q):
    s.sendall(struct.pack(">H", len(q)) + q)
    n = struct.unpack(">H", recv_exact(s, 2))[0]
    return recv_exact(s, n)


def ask(proto, server, name, qtype=1, sni=None, ca=None, path="/dns-query", timeout=5):
    q = build_query(name, qtype)
    if proto == "plain":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        r = s.recv(4096)
    elif proto == "plain-tcp":
        with socket.create_connection((server, 53), timeout=timeout) as s:
            r = stream_query(s, q)
    else:
        ctx = ssl.create_default_context(cafile=ca)
        if proto == "dot":
            with socket.create_connection((server, 853), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni) as s:
                    r = stream_query(s, q)
        elif proto == "doh":
            ctx.set_alpn_protocols(["http/1.1"])
            raw = socket.create_connection((server, 443), timeout=timeout)
            tls = ctx.wrap_socket(raw, server_hostname=sni)
            c = http.client.HTTPSConnection(sni, 443, timeout=timeout)
            c.sock = tls
            hdrs = {"Content-Type": "application/dns-message", "Accept": "application/dns-message"}
            c.request("POST", path, q, hdrs)
            resp = c.getresponse()
            if resp.status != 200:
                raise OSError("http %d" % resp.status)
            r = resp.read()
            c.close()
        else:
            raise SystemExit("unknown protocol")
    return parse_answer(r)


def option(args, flag, default=None):
    return args[args.index(flag) + 1] if flag in args else default


def cmd_query(args):
    proto, server, name = args[0], args[1], args[2]
    try:
        rc, _an, first = ask(proto, server, name, sni=option(args, "--sni"), ca=option(args, "--ca"), path=option(args, "--path", "/dns-query"))
    except Exception:
        # Which exception it was can hold an address and nothing else, but the judge needs only that it failed.
        print("FAIL\t-")
        return
    print("%s\t%s" % (rc, first))


def cmd_scan(addrs):
    def one(a, p):
        s = socket.socket()
        s.settimeout(0.5)
        try:
            return s.connect_ex((a, p)) == 0
        finally:
            s.close()

    for a in addrs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=300) as ex:
            ports = list(range(1, 65536))
            res = list(ex.map(lambda p: one(a, p), ports))
        for p, ok in zip(ports, res):
            if ok:
                print("%s\t%d" % (a, p))
        print("scanned\t%s\t%d" % (a, len(ports)))


def cmd_l13(server, zone):
    """For 30 seconds, many threads send queries for random names to the node over UDP, while 20 queries of the kinds L13
    names (the apex NS and ns1) go over UDP and 20 over TCP. Rows: transport, rcode, answered 0|1. The count of flood
    queries goes to standard error as sent=N."""
    stop = threading.Event()
    sent = [0]
    lock = threading.Lock()

    def flood():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        n = 0
        while not stop.is_set():
            try:
                s.sendto(build_query("f%d.%s.example" % (random.randrange(1 << 30), zone)), (server, 53))
                n += 1
            except OSError:
                pass
        with lock:
            sent[0] += n

    ts = [threading.Thread(target=flood) for _ in range(8)]
    for t in ts:
        t.start()
    time.sleep(2)
    for transport in ("udp", "tcp"):
        for i in range(20):
            name, typ = ("ns1." + zone, 1) if i % 2 else (zone, 2)
            try:
                proto = "plain" if transport == "udp" else "plain-tcp"
                rc, an, _ = ask(proto, server, name, qtype=typ, timeout=3)
                print("%s\t%s\t%d" % (transport, rc, 1 if an > 0 else 0))
            except Exception:
                print("%s\tTIMEOUT\t0" % transport)
            time.sleep(0.5)
    stop.set()
    for t in ts:
        t.join()
    print("%s=%d" % ("sent", sent[0]), file=sys.stderr)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "scan":
        cmd_scan(args)
    elif mode == "query":
        cmd_query(args)
    elif mode == "l13":
        cmd_l13(args[0], args[1])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
