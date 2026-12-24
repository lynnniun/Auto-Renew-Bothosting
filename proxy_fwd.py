#!/usr/bin/env python3
"""Local no-auth HTTP proxy forwarding to an authenticated upstream HTTP proxy.
Chrome cannot use credentials embedded in --proxy-server, so it talks to
127.0.0.1:1080 and this forwarder injects Proxy-Authorization upstream.
Upstream taken from NODE_LINK env: http://user:@host:port
"""
import base64, os, select, socket, threading
from urllib.parse import urlparse, unquote

UP = urlparse(os.environ["NODE_LINK"])
UP_HOST, UP_PORT = UP.hostname, UP.port or 80
AUTH = base64.b64encode(f"{unquote(UP.username or '')}:{unquote(UP.password or '')}".encode()).decode()

def relay(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 60)
            if not r:
                break
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try: s.close()
            except OSError: pass

def handle(client):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        method, target = lines[0].split(b" ")[:2]
        upstream = socket.create_connection((UP_HOST, UP_PORT), timeout=20)
        if method == b"CONNECT":
            req = (f"CONNECT {target.decode()} HTTP/1.1\r\nHost: {target.decode()}\r\n"
                   f"Proxy-Authorization: Basic {AUTH}\r\nProxy-Connection: keep-alive\r\n\r\n")
            upstream.sendall(req.encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = upstream.recv(4096)
                if not chunk:
                    break
                resp += chunk
            if b" 200 " not in resp.split(b"\r\n")[0]:
                client.sendall(resp or b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                upstream.close(); return
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            extra = resp.partition(b"\r\n\r\n")[2]
            if extra:
                client.sendall(extra)
            if rest:
                upstream.sendall(rest)
        else:
            lines.insert(1, f"Proxy-Authorization: Basic {AUTH}".encode())
            upstream.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
        relay(client, upstream)
    except Exception:
        try: client.close()
        except OSError: pass

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 1080))
    srv.listen(128)
    print("proxy forwarder on 127.0.0.1:1080", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
