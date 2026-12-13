"""Proxy-bouncing HTTP layer: configurable rotation interval, pinned borrows, reuse loop."""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field

import requests

from .borrow import BorrowManager, Lease
from .pool import CountryUnavailable, NoProxyAvailable, ProxyPool, Strategy

USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
)


@dataclass
class FetchResult:
    url: str
    status: int | None
    elapsed_ms: float
    attempts: list[dict] = field(default_factory=list)
    content: bytes = b""
    headers: dict = field(default_factory=dict)
    error: str | None = None
    proxy: str | None = None
    country: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and self.error is None

    def text(self, limit: int | None = None) -> str:
        body = self.content.decode("utf-8", errors="replace")
        return body if limit is None else body[:limit]

    def summary(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "ok": self.ok,
            "proxy": self.proxy,
            "country": self.country,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "attempts": len(self.attempts),
            "error": self.error,
        }


class ProxyBouncer:
    """Each request leaves through a borrowed exit.

    Bounce knobs:
      borrow_count     how many proxies are pinned (borrowed) at the same time
      max_reuses       requests one pinned proxy serves before it is released and
                       replaced by a fresh one (0 = reuse until its TTL expires)
      interval         minimum seconds between two requests from this instance
                       (this is the bouncing interval)
      country          only borrow exits tagged with this country code
      countries        rotate randomly between these countries (comma list)
      pin_ttl          how long a pinned proxy may stay borrowed
      direct_fallback  use the direct connection when no proxy is available
      stateless        do not keep cookies between requests (no shared jar)

    ``borrow_count=1, max_reuses=1`` -> a new proxy for every request.
    ``borrow_count=4, max_reuses=10`` -> four exits held; each serves ten
    requests in turn, then is recycled.
    """

    def __init__(
        self,
        proxies: list,
        strategy: Strategy | str = Strategy.RANDOM,
        retries: int = 3,
        timeout: float = 15.0,
        rotate_user_agent: bool = True,
        retry_statuses: tuple[int, ...] = (407, 429, 502, 503, 504),
        ban_on_status: bool = False,
        seed: int | None = None,
        borrow_count: int = 1,
        max_reuses: int = 1,
        interval: float = 0.0,
        country: str | None = None,
        countries: str | list[str] | None = None,
        pin_ttl: float = 120.0,
        direct_fallback: bool = False,
        stateless: bool = False,
    ) -> None:
        if borrow_count < 0 or max_reuses < 0 or interval < 0:
            raise ValueError("borrow_count, max_reuses and interval must be >= 0")
        country_list = self._parse_countries(countries)
        if country_list and country:
            raise ValueError("use either country or countries, not both")
        self.pool = ProxyPool(proxies, strategy=strategy, seed=seed)
        self.borrower = BorrowManager(self.pool, lease_ttl=pin_ttl)
        self.retries = retries
        self.timeout = timeout
        self.rotate_user_agent = rotate_user_agent
        self.retry_statuses = retry_statuses
        self.ban_on_status = ban_on_status
        self.borrow_count = borrow_count
        self.max_reuses = max_reuses
        self.interval = interval
        self.country = country.upper() if country else None
        self.countries = country_list
        self.direct_fallback = direct_fallback
        self.stateless = stateless
        self.session = requests.Session()
        self._rng = random.Random(seed)

        # RLock: _maintain_pins holds the lock while _next_country() takes it again.
        self._lock = threading.RLock()
        self._pins: dict[str, Lease] = {}
        self._reuses: dict[str, int] = {}
        self._thread_pin: dict[int, str] = {}
        self._last_request: float | None = None
        self._ua_index = 0
        self.total_requests = 0

    @staticmethod
    def _parse_countries(countries: str | list[str] | None) -> list[str] | None:
        if not countries:
            return None
        items = countries.split(",") if isinstance(countries, str) else list(countries)
        codes = [item.strip().upper() for item in items if item.strip()]
        if not codes:
            return None
        seen: list[str] = []
        for code in codes:
            if code not in seen:
                seen.append(code)
        return seen

    def _next_country(self, exclude: set[str] | None = None) -> str | None:
        """Country for the next pin: fixed country wins, else a random pick from the list.

        A country from the list that has nothing available is skipped for this
        pick, so rotation degrades to the remaining countries instead of failing.
        ``exclude`` skips countries already known to be busy in this round.
        """
        if self.country:
            return self.country
        if not self.countries:
            return None
        exclude = exclude or set()
        remaining = [c for c in self.countries if c not in exclude]
        if not remaining:
            return None
        available = {
            (state.proxy.country or "").upper() for state in self.pool.available()
        }
        # Only countries with a free exit right now, never one already tried.
        choices = [c for c in remaining if c in available]
        if not choices:
            return None
        with self._lock:
            return self._rng.choice(choices)

    # ------------------------------------------------------------------ pins
    def _maintain_pins(self) -> None:
        """Drop expired/exhausted pins, then top the pinned set back up."""
        with self._lock:
            now = time.monotonic()
            for key in list(self._pins):
                lease = self._pins[key]
                exhausted = bool(self.max_reuses) and self._reuses.get(key, 0) >= self.max_reuses
                if lease.released or lease.expires_at <= now or exhausted:
                    if not lease.released:
                        self.borrower.release(lease, success=True)
                    del self._pins[key]
                    self._reuses.pop(key, None)
                    for tid, pinned in list(self._thread_pin.items()):
                        if pinned == key:
                            del self._thread_pin[tid]
            # borrow_count is a target, not a hard requirement: one dead exit
            # must not take the whole gateway down while healthy pins remain.
            while len(self._pins) < self.borrow_count:
                tried: set[str] = set()
                lease = None
                while lease is None:
                    country = self._next_country(exclude=tried)
                    if country is None and (self.country or self.countries):
                        if not self._pins:
                            raise NoProxyAvailable(
                                f"no proxy available in countries {self.countries}"
                                if self.countries
                                else "no proxy available"
                            )
                        return  # degrade to the pins that are still alive
                    try:
                        lease = self.borrower.borrow(timeout=self.timeout, country=country)
                    except (CountryUnavailable, NoProxyAvailable):
                        # Busy, exhausted or timed out - try another country.
                        tried.add(country)
                        if self.country or len(tried) >= len(self.countries or []):
                            if not self._pins:
                                raise NoProxyAvailable(
                                    f"no proxy available in country {country}"
                                ) from None
                            return
                if lease.proxy.key in self._pins:
                    self.borrower.release(lease)
                    break
                self._pins[lease.proxy.key] = lease
                self._reuses[lease.proxy.key] = 0

    def _pick_for_thread(self) -> Lease | None:
        with self._lock:
            tid = threading.get_ident()
            current = self._thread_pin.get(tid)
            if current in self._pins:
                self._reuses[current] = self._reuses.get(current, 0) + 1
                return self._pins[current]
            if not self._pins:
                return None
            key = min(self._pins, key=lambda k: (self._reuses.get(k, 0), k))
            self._thread_pin[tid] = key
            self._reuses[key] = self._reuses.get(key, 0) + 1
            return self._pins[key]

    def _drop_pin(self, key: str, success: bool) -> None:
        with self._lock:
            lease = self._pins.pop(key, None)
            self._reuses.pop(key, None)
            for tid, pinned in list(self._thread_pin.items()):
                if pinned == key:
                    del self._thread_pin[tid]
        if lease is not None and not lease.released:
            self.borrower.release(lease, success=success)

    def pinned(self) -> list[dict]:
        """Currently pinned exits and how many requests each has served."""
        with self._lock:
            return [
                {
                    "proxy": lease.proxy.masked,
                    "country": lease.proxy.country,
                    "reuses": self._reuses.get(key, 0),
                    "ttl_left": round(lease.remaining, 1),
                }
                for key, lease in self._pins.items()
            ]

    def close(self) -> None:
        with self._lock:
            pins = list(self._pins.values())
            self._pins.clear()
            self._reuses.clear()
            self._thread_pin.clear()
        for lease in pins:
            if not lease.released:
                self.borrower.release(lease, success=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # --------------------------------------------------------------- request
    def _next_ua(self) -> str:
        if not self.rotate_user_agent:
            return USER_AGENTS[0]
        ua = USER_AGENTS[self._ua_index % len(USER_AGENTS)]
        self._ua_index += 1
        return ua

    def _pace(self) -> None:
        if self.interval <= 0:
            return
        with self._lock:
            last = self._last_request
        if last is not None:
            wait = self.interval - (time.monotonic() - last)
            if wait > 0:
                time.sleep(wait)

    def fetch(self, url: str, method: str = "GET", **kwargs) -> FetchResult:
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.setdefault("User-Agent", self._next_ua())
        headers.setdefault("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
        headers.setdefault("Accept-Language", "en-US,en;q=0.9,id;q=0.8")
        kwargs["headers"] = headers

        result = FetchResult(url=url, status=None, elapsed_ms=0.0)
        started = time.monotonic()
        if self.direct_fallback:
            # Mark results that used the direct connection so an IP leak is visible.
            result.attempts.append({"note": "direct-fallback enabled"})

        for attempt_no in range(self.retries + 1):
            self._pace()
            try:
                self._maintain_pins()
            except NoProxyAvailable as exc:
                if not self.direct_fallback:
                    result.error = str(exc)
                    break
                lease = None
            else:
                lease = self._pick_for_thread()

            attempt = {"attempt": attempt_no + 1}
            t0 = time.monotonic()
            try:
                if self.stateless:
                    # No cookie jar: nothing carries between proxies/requests.
                    resp = requests.request(
                        method,
                        url,
                        proxies=lease.proxy.requests_proxies() if lease else None,
                        timeout=self.timeout,
                        **kwargs,
                    )
                else:
                    resp = self.session.request(
                        method,
                        url,
                        proxies=lease.proxy.requests_proxies() if lease else None,
                        timeout=self.timeout,
                        **kwargs,
                    )
                latency = (time.monotonic() - t0) * 1000
                status_retry = resp.status_code in self.retry_statuses
                if lease is not None:
                    attempt["proxy"] = lease.proxy.masked
                    attempt["country"] = lease.proxy.country
                    if status_retry:
                        self._drop_pin(lease.proxy.key, success=False)
                    else:
                        self.borrower.report_healthy(lease, latency)
                else:
                    attempt["proxy"] = "direct"
                attempt.update(status=resp.status_code, latency_ms=round(latency, 1))
                result.attempts.append(attempt)
                result.status = resp.status_code
                result.headers = dict(resp.headers)
                result.content = resp.content
                result.proxy = attempt.get("proxy")
                result.country = attempt.get("country")
                if status_retry and self.ban_on_status:
                    continue
                break
            except requests.RequestException as exc:
                latency = (time.monotonic() - t0) * 1000
                if lease is not None:
                    attempt["proxy"] = lease.proxy.masked
                    attempt["country"] = lease.proxy.country
                    self._drop_pin(lease.proxy.key, success=False)
                else:
                    attempt["proxy"] = "direct"
                attempt.update(error=type(exc).__name__, latency_ms=round(latency, 1))
                result.attempts.append(attempt)
                result.error = f"{type(exc).__name__}: {exc}"
            finally:
                with self._lock:
                    self._last_request = time.monotonic()
                    self.total_requests += 1

        result.elapsed_ms = (time.monotonic() - started) * 1000
        if result.status is not None:
            result.error = None
        return result

    def fetch_many(self, urls, interval: float | None = None, **kwargs) -> list[FetchResult]:
        """Loop over URLs, bouncing according to the configured interval/reuse rules.

        ``interval`` overrides the instance interval for this loop only.
        """
        saved = self.interval
        if interval is not None:
            self.interval = interval
        try:
            return [self.fetch(url, **kwargs) for url in urls]
        finally:
            self.interval = saved
