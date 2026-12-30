#!/usr/bin/env python3
"""What the scenario nodesfirst (p6-ops 11.6.1) asks from the client machine that client-tools.py has no mode for. Standard
library only, as there. The server name and the DoH path identify the Endpoint, so they come on standard input.

  nf-client.py doh SOURCE SERVER NAME CA   one A query over DoH from SOURCE, so that the node may learn that address; standard
                                           input is the server name and the path, a line each. Prints RCODE<TAB>FIRST_A.
  nf-client.py exit SOURCE ADDR NAME       one TLS connection from SOURCE to ADDR:443 for NAME, which a node's proxy takes only
                                           with a grant. Prints `exit` when the lab's exit answered it, else `no`.
"""
import http.client
import importlib.util
import os
import socket
import ssl
import sys

# The name of the certificate of `faulttool exit` (internal/vmlab/faulttool/secrecy.go): an answer with another one did not
# come through the exit.
EXIT_NAME = b"vmlab-exit"


def tools():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "client-tools.py")
    spec = importlib.util.spec_from_file_location("client_tools", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def doh(source, server, name, ca):
    sni = sys.stdin.readline().strip()
    path = sys.stdin.readline().strip()
    t = tools()
    ctx = ssl.create_default_context(cafile=ca)
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection((server, 443), timeout=5, source_address=(source, 0))
    conn = http.client.HTTPSConnection(sni, 443, timeout=5)
    conn.sock = ctx.wrap_socket(raw, server_hostname=sni)
    conn.request("POST", path, t.build_query(name), {"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
    resp = conn.getresponse()
    if resp.status != 200:
        raise OSError("http %d" % resp.status)
    rcode, _answers, first = t.parse_answer(resp.read())
    conn.close()
    return "%s\t%s" % (rcode, first)


def through_exit(source, addr, name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the exit's certificate is its own; it is recognised by its name below
    with socket.create_connection((addr, 443), timeout=5, source_address=(source, 0)) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as s:
            cert = s.getpeercert(binary_form=True) or b""
            line = s.recv(16)
    return "exit" if line == b"ok\n" and EXIT_NAME in cert else "no"


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "doh":
        failed = "FAIL\t-"
        run = lambda: doh(args[0], args[1], args[2], args[3])
    elif mode == "exit":
        failed = "no"
        run = lambda: through_exit(args[0], args[1], args[2])
    else:
        raise SystemExit(__doc__)
    try:
        print(run())
    except Exception:
        # Which exception it was can hold the server name; the judge needs only that it failed.
        print(failed)


if __name__ == "__main__":
    main()
