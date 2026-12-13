"""Proxy value objects shared by the pool, fetcher, and borrow manager."""

from __future__ import annotations

from dataclasses import dataclass, replace
from urllib.parse import quote, urlsplit

SUPPORTED_SCHEMES = frozenset({"http", "https", "socks4", "socks5", "socks5h"})


@dataclass(frozen=True, slots=True)
class Proxy:
    """One proxy endpoint.

    Accepts the common list formats:
        host:port
        host:port:user:pass
        user:pass@host:port
        scheme://[user:pass@]host:port
    """

    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    country: str | None = None
    provider: str | None = None

    @classmethod
    def parse(cls, raw: str) -> "Proxy":
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            raise ValueError("empty or commented proxy line")
        if "://" in raw:
            parts = urlsplit(raw)
            scheme = parts.scheme.lower()
            if scheme not in SUPPORTED_SCHEMES:
                raise ValueError(f"unsupported proxy scheme {scheme!r} in {raw!r}")
            if not parts.hostname or not parts.port:
                raise ValueError(f"proxy needs host and port: {raw!r}")
            return cls(
                scheme=scheme,
                host=parts.hostname,
                port=parts.port,
                username=parts.username,
                password=parts.password,
            )
        if "@" in raw:
            creds, hostport = raw.rsplit("@", 1)
            user, _, pwd = creds.partition(":")
            host, port = hostport.rsplit(":", 1)
            return cls("http", host, int(port), user or None, pwd or None)
        fields = raw.split(":")
        if len(fields) == 2:
            return cls("http", fields[0], int(fields[1]))
        if len(fields) == 4:
            return cls("http", fields[0], int(fields[1]), fields[2] or None, fields[3] or None)
        raise ValueError(f"cannot parse proxy line: {raw!r}")

    @property
    def key(self) -> str:
        """Stable identity used in pool state and leases."""
        return f"{self.scheme}://{self.username or ''}@{self.host}:{self.port}"

    @property
    def url(self) -> str:
        auth = ""
        if self.username:
            auth = quote(self.username, safe="")
            if self.password:
                auth += ":" + quote(self.password, safe="")
            auth += "@"
        return f"{self.scheme}://{auth}{self.host}:{self.port}"

    @property
    def masked(self) -> str:
        if not self.username:
            return f"{self.scheme}://{self.host}:{self.port}"
        return f"{self.scheme}://{self.username}:***@{self.host}:{self.port}"

    def requests_proxies(self) -> dict[str, str]:
        """Mapping accepted by the ``requests`` ``proxies=`` argument.

        ``socks5``/``socks4`` are upgraded to ``socks5h``/``socks4a``: requests
        defaults those to local DNS resolution (rdns=False), which leaks the
        target hostname through our own resolver. The ``h``/``a`` variants
        resolve the name at the proxy instead.
        """
        url = self.url
        if self.scheme == "socks5":
            url = "socks5h://" + url[len("socks5://"):]
        elif self.scheme == "socks4":
            url = "socks4a://" + url[len("socks4://"):]
        return {"http": url, "https": url}

    def with_location(self, country: str | None = None, provider: str | None = None) -> "Proxy":
        return replace(self, country=country or self.country, provider=provider or self.provider)
