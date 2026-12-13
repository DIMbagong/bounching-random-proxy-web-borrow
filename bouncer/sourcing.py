"""Self-sourcing proxy pool: harvest public lists, validate in parallel, feed the pool.

No paid proxy needed - the pool is filled from freely published proxy lists,
then only the proxies that actually answer a check URL survive. Validators
parse the check response, so a captive portal or error page is not mistaken
for a working exit.
"""

from __future__ import annotations

import json
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

import requests

from .loader import parse_proxy_lines
from .models import Proxy
from .pool import ProxyPool

# Publicly published proxy lists (plain text, one proxy per line).
DEFAULT_SOURCES = (
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",
)

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$")


def _parse_check_body(text: str) -> str | None:
    """Return the reported origin IP(s) from a check response, or None if it is not one."""
    text = text.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        origin = data.get("origin") or data.get("ip")
        if not origin:
            return None
        ips = [part.strip() for part in str(origin).split(",")]
        if all(_IP_RE.match(ip) for ip in ips if ip):
            return ",".join(ips)
        return None
    first = text.splitlines()[0].strip()
    return first if _IP_RE.match(first) else None


def validate_proxy(
    proxy: Proxy,
    check_url: str = "http://httpbin.org/ip",
    timeout: float = 8.0,
) -> dict:
    """Return {proxy, alive, exit_ip, latency_ms} - alive only when the body is a real IP reply."""
    t0 = time.monotonic()
    try:
        resp = requests.get(
            check_url,
            proxies=proxy.requests_proxies(),
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; BouncerValidator/1.0)"},
        )
    except requests.RequestException as exc:
        return {"proxy": proxy.masked, "url": proxy.url, "alive": False, "error": type(exc).__name__}
    latency = (time.monotonic() - t0) * 1000
    exit_ip = _parse_check_body(resp.text) if resp.status_code == 200 else None
    if exit_ip is None:
        return {"proxy": proxy.masked, "url": proxy.url, "alive": False, "error": f"HTTP {resp.status_code} / not an IP reply"}
    return {
        "proxy": proxy.masked,
        "url": proxy.url,
        "alive": True,
        "exit_ip": exit_ip,
        "latency_ms": round(latency, 1),
        "country": proxy.country,
    }


def resolve_country(ip: str, timeout: float = 5.0) -> str | None:
    """Look the exit IP up in ip-api.com (free, 45 req/min). Returns a country code or None."""
    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,countryCode", timeout=timeout)
        data = resp.json()
        return data.get("countryCode") if data.get("status") == "success" else None
    except (requests.RequestException, ValueError):
        return None


def direct_egress_ip(check_url: str = "http://httpbin.org/ip", timeout: float = 8.0) -> str | None:
    """Our own public IP without any proxy - the baseline a real exit must differ from."""
    try:
        resp = requests.get(check_url, timeout=timeout)
        origin = _parse_check_body(resp.text) if resp.status_code == 200 else None
    except requests.RequestException:
        return None
    return origin.split(",")[0].strip() if origin else None


def _is_transparent(exit_ip: str | None, direct_ip: str | None) -> bool:
    """A proxy is transparent when our own IP appears in the reported origin chain.

    httpbin reports ``origin`` as ``client,proxy1,proxy2...`` - the first hop is
    the real client. If our direct IP is anywhere in there, the proxy leaked it.
    """
    if not exit_ip or not direct_ip:
        return False
    return direct_ip in [part.strip() for part in exit_ip.split(",")]


def harvest_into(
    pool: ProxyPool,
    sources=DEFAULT_SOURCES,
    check_url: str = "http://httpbin.org/ip",
    max_check: int | None = 150,
    workers: int = 32,
    timeout: float = 8.0,
    geotag: bool = False,
    reject_transparent: bool = True,
) -> HarvestReport:
    """Harvest public lists directly into an existing pool (validated proxies only stay useful).

    Dead candidates are marked dead in the pool, transparent proxies (ones that
    forward our real IP) are marked dead, alive ones get a success report.
    """
    started = time.monotonic()
    report = HarvestReport()
    lines, ok, failed = fetch_lists(sources)
    report.sources_ok, report.sources_failed = ok, failed
    report.fetched = len(lines)

    proxies: list[Proxy] = []
    seen: set[str] = set()
    for proxy in parse_proxy_lines(lines, skip_invalid=True):
        if proxy.key in seen:
            continue
        seen.add(proxy.key)
        proxies.append(proxy)
    report.parsed = report.unique = len(proxies)
    if max_check is not None:
        proxies = proxies[:max_check]

    direct_ip = direct_egress_ip(check_url, timeout) if reject_transparent else None
    report.direct_ip = direct_ip

    pool.extend(proxies)
    by_url = {p.url: p for p in proxies}
    transparent: list[str] = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(validate_proxy, proxy, check_url, timeout) for proxy in proxies]
        for future in as_completed(futures):
            entry = future.result()
            if entry.get("alive") and reject_transparent and _is_transparent(entry.get("exit_ip"), direct_ip):
                entry["alive"] = False
                entry["error"] = "transparent (leaks our IP)"
                transparent.append(entry["url"])
            if entry.get("alive"):
                report.alive += 1
                report.alive_proxies.append(entry)
            else:
                report.dead += 1
    report.transparent = len(transparent)


@dataclass
class HarvestReport:
    fetched: int = 0
    parsed: int = 0
    unique: int = 0
    alive: int = 0
    dead: int = 0
    transparent: int = 0
    direct_ip: str | None = None
    sources_ok: list[str] = field(default_factory=list)
    sources_failed: list[str] = field(default_factory=list)
    alive_proxies: list = field(default_factory=list)
    elapsed_s: float = 0.0

    def summary(self) -> dict:
        return {
            "fetched": self.fetched,
            "parsed": self.parsed,
            "unique": self.unique,
            "alive": self.alive,
            "dead": self.dead,
            "transparent": self.transparent,
            "direct_ip": self.direct_ip,
            "sources_ok": len(self.sources_ok),
            "sources_failed": len(self.sources_failed),
            "elapsed_s": round(self.elapsed_s, 1),
        }


def fetch_lists(sources, timeout: float = 15.0) -> tuple[list[str], list[str], list[str]]:
    """Download source lists. Returns (lines, ok_sources, failed_sources)."""
    lines: list[str] = []
    ok: list[str] = []
    failed: list[str] = []
    for url in sources:
        try:
            resp = requests.get(url, timeout=timeout)
            if resp.status_code == 200:
                lines.extend(resp.text.splitlines())
                ok.append(url)
            else:
                failed.append(f"{url} (HTTP {resp.status_code})")
        except requests.RequestException as exc:
            failed.append(f"{url} ({type(exc).__name__})")
    return lines, ok, failed


def harvest_into(
    pool: ProxyPool,
    sources=DEFAULT_SOURCES,
    check_url: str = "http://httpbin.org/ip",
    max_check: int | None = 150,
    workers: int = 32,
    timeout: float = 8.0,
    geotag: bool = False,
) -> HarvestReport:
    """Harvest public lists directly into an existing pool (validated proxies only stay useful).

    Dead candidates are marked dead in the pool, alive ones get a success report.
    """
    started = time.monotonic()
    report = HarvestReport()
    lines, ok, failed = fetch_lists(sources)
    report.sources_ok, report.sources_failed = ok, failed
    report.fetched = len(lines)

    proxies: list[Proxy] = []
    seen: set[str] = set()
    for proxy in parse_proxy_lines(lines):
        if proxy.key in seen:
            continue
        seen.add(proxy.key)
        proxies.append(proxy)
    report.parsed = report.unique = len(proxies)
    if max_check is not None:
        proxies = proxies[:max_check]

    pool.extend(proxies)
    by_url = {p.url: p for p in proxies}

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(validate_proxy, proxy, check_url, timeout) for proxy in proxies]
        for future in as_completed(futures):
            entry = future.result()
            if entry.get("alive"):
                report.alive += 1
                report.alive_proxies.append(entry)
            else:
                report.dead += 1

    if geotag and report.alive_proxies:
        with ThreadPoolExecutor(max_workers=4) as executor:
            countries = list(
                executor.map(lambda e: resolve_country(e["exit_ip"].split(",")[-1]), report.alive_proxies)
            )
        for entry, country in zip(report.alive_proxies, countries):
            entry["country"] = country

    alive_urls = {entry["url"]: entry for entry in report.alive_proxies}
    for state in pool:
        entry = alive_urls.get(state.proxy.url)
        if entry is not None:
            state.proxy = state.proxy.with_location(country=entry.get("country"))
            pool.report_success(state.proxy, latency_ms=entry.get("latency_ms"))
        elif state.proxy.url in by_url:
            pool.report_dead(state.proxy, reason="validation failed")

    report.elapsed_s = time.monotonic() - started
    return report


def harvest(
    sources=DEFAULT_SOURCES,
    check_url: str = "http://httpbin.org/ip",
    max_check: int | None = 150,
    workers: int = 32,
    timeout: float = 8.0,
    pool: ProxyPool | None = None,
    geotag: bool = False,
    reject_transparent: bool = True,
) -> HarvestReport:
    """Harvest public lists and validate proxies in parallel.

    ``max_check`` caps how many candidates are validated (None = all).
    ``geotag`` resolves each alive exit's country and tags it in the pool.
    ``reject_transparent`` drops proxies that leak our own IP.
    Valid proxies are reported and, when a ``pool`` is given, added to it.
    """
    if pool is not None:
        return harvest_into(
            pool,
            sources=sources,
            check_url=check_url,
            max_check=max_check,
            workers=workers,
            timeout=timeout,
            geotag=geotag,
            reject_transparent=reject_transparent,
        )

    started = time.monotonic()
    report = HarvestReport()
    lines, ok, failed = fetch_lists(sources)
    report.sources_ok, report.sources_failed = ok, failed
    report.fetched = len(lines)

    proxies: list[Proxy] = []
    seen: set[str] = set()
    for proxy in parse_proxy_lines(lines):
        if proxy.key in seen:
            continue
        seen.add(proxy.key)
        proxies.append(proxy)
    report.parsed = len(proxies)
    report.unique = len(proxies)
    if max_check is not None:
        proxies = proxies[:max_check]

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(validate_proxy, proxy, check_url, timeout) for proxy in proxies]
        for future in as_completed(futures):
            entry = future.result()
            if entry.get("alive"):
                report.alive += 1
                report.alive_proxies.append(entry)
            else:
                report.dead += 1

    if geotag and report.alive_proxies:
        with ThreadPoolExecutor(max_workers=4) as executor:
            countries = list(
                executor.map(lambda e: resolve_country(e["exit_ip"].split(",")[-1]), report.alive_proxies)
            )
        for entry, country in zip(report.alive_proxies, countries):
            entry["country"] = country

    report.elapsed_s = time.monotonic() - started
    return report


def refresh_file(
    path: str | Path,
    sources=DEFAULT_SOURCES,
    check_url: str = "http://httpbin.org/ip",
    max_check: int | None = 150,
    workers: int = 32,
    timeout: float = 8.0,
    min_alive: int = 1,
    geotag: bool = False,
    reject_transparent: bool = True,
) -> HarvestReport:
    """Harvest, validate, and rewrite a proxy file with only the alive proxies."""
    pool = ProxyPool()
    report = harvest(
        sources=sources,
        check_url=check_url,
        max_check=max_check,
        workers=workers,
        timeout=timeout,
        pool=pool,
        geotag=geotag,
        reject_transparent=reject_transparent,
    )
    if report.alive >= min_alive:
        alive = [state.proxy for state in pool if state.successes > 0]
        lines = [
            f"{proxy.url};{proxy.country}" if proxy.country else proxy.url for proxy in alive
        ]
        Path(path).expanduser().write_text(
            "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
        )
        report.alive_proxies = [
            {"proxy": p.masked, "url": p.url, "country": p.country} for p in alive
        ]
    return report
