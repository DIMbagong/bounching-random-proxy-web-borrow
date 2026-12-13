"""Local bouncing proxy gateway: any client points at 127.0.0.1:port and each
request leaves through a different borrowed exit.

Plain HTTP requests are forwarded through the bouncer. HTTPS is tunnelled with
CONNECT (a raw TCP relay - the client keeps its own TLS end-to-end).
"""

from __future__ import annotations

import http.client
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import requests

from .fetcher import ProxyBouncer
from .pool import NoProxyAvailable, ProxyPool
from .sourcing import harvest

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"}


def redact_target(path: str) -> str:
    """Log-safe form of a request target: drop the query string, keep host+path."""
    return path.split("?", 1)[0]


def redact_headers(headers) -> dict:
    """Copy headers with sensitive values replaced."""
    return {k: ("***" if k.lower() in SENSITIVE_HEADERS else v) for k, v in headers.items()}


def is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


class AutoSource:
    """Re-harvest public proxy lists in the background when the pool runs dry."""

    def __init__(self, pool: ProxyPool, every: float = 120.0, max_check: int = 150) -> None:
        self.pool = pool
        self.every = every
        self.max_check = max_check
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._stop = threading.Event()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self.every):
            if len(self.pool.available()) >= 5:
                continue
            report = harvest(max_check=self.max_check, pool=self.pool)
            print(
                f"[autosource] +{report.alive} alive "
                f"({report.dead} dead of {report.unique} candidates)"
            )


class GatewayHandler(BaseHTTPRequestHandler):
    server_version = "BouncerGateway/1.0"

    # ---------------------------------------------------------------- helpers
    def _bouncer(self) -> ProxyBouncer:
        return self.server.bouncer

    def _authorized(self) -> bool:
        """Token gate: when the server has a token, every request must carry it.

        Accepted as ``Proxy-Authorization: Basic <token>`` (curl -U), as the
        password of ``user:token``, or as ``X-Bouncer-Token: <token>``.
        """
        token = self.server.token
        if not token:
            return True
        supplied = self.headers.get("X-Bouncer-Token")
        if supplied == token:
            return True
        auth = self.headers.get("Proxy-Authorization", "")
        if auth.startswith("Basic "):
            import base64

            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8", "replace")
            except ValueError:
                return False
            return decoded == token or decoded.split(":", 1)[-1] == token
        return False

    def _deny(self, code: int, message: str) -> None:
        self.send_error(code, message)

    def _host_allowed(self, host: str) -> bool:
        allow = self.server.allowlist
        if not allow:
            return True
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith("." + d) for d in allow)

    def _borrow(self):
        bouncer = self._bouncer()
        bouncer._maintain_pins()
        return bouncer._pick_for_thread()

    def _open_via_proxy(self, proxy, host: str, port: int, timeout: float) -> socket.socket:
        if proxy is None:
            return socket.create_connection((host, port), timeout=timeout)
        if proxy.scheme.startswith("socks"):
            return self._open_socks(proxy, host, port, timeout)
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
        # HTTP proxies need CONNECT for a tunnel, with or without authentication.
        auth = ""
        if proxy.username:
            import base64

            token = base64.b64encode(f"{proxy.username}:{proxy.password or ''}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {token}\r\n"
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n".encode())
        # Read the full CONNECT reply (headers end with a blank line). A partial
        # read would leave stray "\r\n" in the buffer and break the client's TLS.
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b" 200 " not in buf.split(b"\r\n", 1)[0]:
            sock.close()
            raise OSError(f"proxy CONNECT failed: {buf.split(b'\r\n', 1)[0]!r}")
        return sock

    @staticmethod
    def _open_socks(proxy, host: str, port: int, timeout: float) -> socket.socket:
        import socks as pysocks

        kind = pysocks.SOCKS5 if proxy.scheme in ("socks5", "socks5h") else pysocks.SOCKS4
        sock = pysocks.socksocket()
        # Always resolve names at the proxy (rdns=True): resolving locally would
        # leak the target hostname through our own DNS.
        sock.set_proxy(
            kind,
            proxy.host,
            proxy.port,
            rdns=True,
            username=proxy.username,
            password=proxy.password,
        )
        sock.settimeout(timeout)
        sock.connect((host, port))
        return sock

    # ----------------------------------------------------------------- CONNECT
    def do_CONNECT(self):  # noqa: N802
        if not self._authorized():
            self._deny(407, "proxy token required")
            return
        host, _, port = self.path.rpartition(":")
        host, port = host or self.path, int(port or 443)
        if not self._host_allowed(host):
            self._deny(403, f"host not in allowlist: {host}")
            return
        if not self.server.tunnel_slots.acquire(blocking=False):
            self._deny(503, "too many tunnels")
            return
        try:
            self._tunnel(host, port)
        finally:
            self.server.tunnel_slots.release()

    def _tunnel(self, host: str, port: int) -> None:
        try:
            lease = self._borrow()
        except NoProxyAvailable:
            self._deny(503, "no proxy available")
            return
        try:
            upstream = self._open_via_proxy(lease.proxy if lease else None, host, port, self.server.timeout)
        except OSError as exc:
            if lease:
                self.server.bouncer._drop_pin(lease.proxy.key, success=False)
            reason = type(exc).__name__
            print(f"[gateway] CONNECT {host}:{port} upstream error: {reason}", flush=True)
            self._deny(502, "upstream tunnel failed")
            return
        # Hand-write the 200 reply: end_headers() appends a blank line, and any
        # extra "\r\n" in front of the client's TLS handshake breaks it.
        self.wfile.write(
            f"{self.protocol_version} 200 Connection established\r\n"
            f"Proxy-Agent: {self.server_version}\r\n\r\n".encode()
        )
        self.wfile.flush()
        self._relay(self.connection, upstream)

    @staticmethod
    def _relay(client: socket.socket, upstream: socket.socket, idle_timeout: float = 120.0) -> None:
        """Bidirectional pump that dies on idle so tunnels cannot hang forever."""
        client.settimeout(idle_timeout)
        upstream.settimeout(idle_timeout)

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        t.start()
        pump(client, upstream)
        t.join(timeout=5)
        upstream.close()

    # -------------------------------------------------------------------- HTTP
    def _handle_http(self):
        if not self._authorized():
            self._deny(407, "proxy token required")
            return
        bouncer = self._bouncer()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}

        if self.path.startswith("http://") or self.path.startswith("https://"):
            url = self.path
        else:
            url = f"http://{self.headers.get('Host', 'localhost')}{self.path}"

        target_host = urlsplit(url).hostname or ""
        if not self._host_allowed(target_host):
            self._deny(403, f"host not in allowlist: {target_host}")
            return

        executor = getattr(self.server, "fetch_executor", None)
        fetch = lambda: bouncer.fetch(  # noqa: E731
            url, method=self.command, data=body or None, headers=headers, allow_redirects=False
        )
        # Dispatch to the worker pool: slow public proxies no longer pin one
        # thread per client connection.
        result = executor.submit(fetch).result() if executor is not None else fetch()

        if result.status is not None:
            self.send_response(result.status)
            for key, value in result.headers.items():
                if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(result.content)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(result.content)
        else:
            # Never echo upstream details (proxy IPs, full URLs, query strings)
            # back to the client - only a generic reason.
            reason = (result.error or "unknown").split(":", 1)[0]
            print(f"[gateway] {redact_target(url)} upstream error: {reason}", flush=True)
            self.send_error(502, "upstream request failed")

    do_GET = _handle_http
    do_POST = _handle_http
    do_PUT = _handle_http
    do_DELETE = _handle_http
    do_PATCH = _handle_http
    do_HEAD = _handle_http
    do_OPTIONS = _handle_http

    def log_message(self, fmt, *args):
        """Redacted access log: no query strings, no credentials, silenceable."""
        if getattr(self.server, "quiet", False):
            return
        target = redact_target(self.requestline.split(" ")[1]) if self.requestline else "-"
        command = self.requestline.split(" ")[0] if self.requestline else "-"
        status = args[1] if len(args) > 1 else ""
        print(f"[gateway] {self.address_string()} {command} {target} {status}", flush=True)


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, bouncer: ProxyBouncer, timeout: float = 30.0):
        super().__init__(address, handler)
        self.bouncer = bouncer
        self.timeout = timeout
        self.token: str | None = None
        self.allowlist: set[str] | None = None
        self.tunnel_slots = threading.BoundedSemaphore(64)
        self.fetch_executor: ThreadPoolExecutor | None = None
        self.quiet = False


def run(
    proxies,
    host: str = "127.0.0.1",
    port: int = 8899,
    country: str | None = None,
    countries: str | None = None,
    interval: float = 0.0,
    borrow_count: int = 2,
    reuses: int = 5,
    direct_fallback: bool = False,
    autosource: bool = False,
    source_every: float = 120.0,
    token: str | None = None,
    allow_remote: bool = False,
    allowlist: str | None = None,
    max_tunnels: int = 64,
    fetch_workers: int = 16,
    quiet: bool = False,
) -> None:
    """Start the gateway.

    Secure defaults: binds loopback only (``allow_remote`` is required to bind
    elsewhere), refuses everything when a token is set but not supplied by the
    client, can restrict CONNECT targets to a comma-separated domain allowlist,
    caps concurrent tunnels and redacts logs.
    """
    if not is_loopback(host) and not allow_remote:
        raise ValueError(
            f"refusing to bind {host}: that would expose an open proxy. "
            "Pass allow_remote=True (and a token) if you really mean it."
        )
    if not is_loopback(host) and not token:
        raise ValueError("a non-loopback gateway requires a token")

    bouncer = ProxyBouncer(
        proxies,
        country=country,
        countries=countries,
        interval=interval,
        borrow_count=borrow_count,
        max_reuses=reuses,
        direct_fallback=direct_fallback,
        # A dead exit is dropped and the request is retried on the next one.
        retries=max(1, borrow_count),
    )
    server = GatewayServer((host, port), GatewayHandler, bouncer)
    server.token = token
    server.allowlist = {d.strip().lower() for d in allowlist.split(",") if d.strip()} if allowlist else None
    server.tunnel_slots = threading.BoundedSemaphore(max_tunnels)
    server.quiet = quiet
    server.fetch_executor = ThreadPoolExecutor(max_workers=fetch_workers, thread_name_prefix="fetch")
    if autosource:
        AutoSource(bouncer.pool, every=source_every).start()
    print(
        f"bouncing gateway on http://{host}:{port}  proxies={len(bouncer.pool)} "
        f"country={country or countries or 'any'} token={'set' if token else 'off'} "
        f"allowlist={len(server.allowlist) if server.allowlist else 'any'} max_tunnels={max_tunnels}"
    )
    if direct_fallback:
        print("WARNING: direct-fallback is ON - requests may leak your real IP")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if server.fetch_executor is not None:
            server.fetch_executor.shutdown(wait=False)
        bouncer.close()
        print("gateway stopped")
