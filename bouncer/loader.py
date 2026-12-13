"""Proxy loading and cleanup helpers."""

from __future__ import annotations

from pathlib import Path

from .models import Proxy


def parse_proxy_lines(lines, default_country: str | None = None, skip_invalid: bool = False) -> list[Proxy]:
    """Parse proxy lines. Optional country tag: ``host:port;US`` or ``;country`` suffix.

    ``skip_invalid`` drops malformed lines instead of raising, so one bad line
    in a harvested list cannot abort the whole load.
    """
    proxies: list[Proxy] = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        country = default_country
        if ";" in line:
            line, _, tag = line.partition(";")
            tag = tag.strip().upper()
            if tag:
                country = tag
        try:
            proxy = Proxy.parse(line)
        except ValueError:
            if skip_invalid:
                continue
            raise
        if country:
            proxy = proxy.with_location(country=country.upper())
        proxies.append(proxy)
    return proxies


def load_proxies(path: str | Path, default_country: str | None = None, skip_invalid: bool = False) -> list[Proxy]:
    """Read a proxy list file (one proxy per line) and return parsed proxies."""
    text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
    return parse_proxy_lines(
        text.splitlines(), default_country=default_country, skip_invalid=skip_invalid
    )


def dedupe(proxies) -> list[Proxy]:
    seen: set[str] = set()
    unique: list[Proxy] = []
    for proxy in proxies:
        if proxy.key in seen:
            continue
        seen.add(proxy.key)
        unique.append(proxy)
    return unique


def export_proxies(proxies, path: str | Path, masked: bool = False) -> int:
    """Write proxies back to a file in scheme://host:port form. Returns the count."""
    lines = [proxy.masked if masked else proxy.url for proxy in proxies]
    Path(path).expanduser().write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)
