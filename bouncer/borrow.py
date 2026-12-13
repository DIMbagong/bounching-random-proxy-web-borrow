"""Exclusive proxy leases so concurrent workers never share one exit at a time."""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from .models import Proxy
from .pool import CountryUnavailable, NoProxyAvailable, ProxyPool


@dataclass(eq=False)
class Lease:
    proxy: Proxy
    acquired_at: float
    expires_at: float
    released: bool = False

    @property
    def remaining(self) -> float:
        return max(0.0, self.expires_at - time.monotonic())


class BorrowManager:
    """Hands out temporary, exclusive use of a proxy.

    A borrowed proxy is not handed to anyone else until it is released or its
    lease TTL expires (expired leases are reaped automatically on the next
    borrow), so a multi-step session keeps one consistent exit IP.
    """

    def __init__(
        self,
        pool: ProxyPool,
        lease_ttl: float = 60.0,
        max_leases_per_proxy: int = 1,
    ) -> None:
        self.pool = pool
        self.lease_ttl = lease_ttl
        self.max_leases_per_proxy = max_leases_per_proxy
        self._cond = threading.Condition()
        self._active: dict[str, list[Lease]] = {}

    def _reap_expired(self, now: float) -> None:
        for key in list(self._active):
            leases = self._active[key]
            for lease in leases:
                if not lease.released and lease.expires_at <= now:
                    lease.released = True
            self._active[key] = [lease for lease in leases if not lease.released]
            if not self._active[key]:
                del self._active[key]

    def borrow(
        self,
        timeout: float | None = None,
        exclude: set[str] | None = None,
        country: str | None = None,
    ) -> Lease:
        exclude = exclude or set()
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cond:
            while True:
                now = time.monotonic()
                self._reap_expired(now)
                busy = {
                    key
                    for key, leases in self._active.items()
                    if len(leases) >= self.max_leases_per_proxy
                }
                try:
                    state = self.pool.acquire(exclude=exclude | busy, country=country)
                except CountryUnavailable:
                    raise
                except NoProxyAvailable:
                    state = None
                if state is not None:
                    lease = Lease(
                        proxy=state.proxy,
                        acquired_at=now,
                        expires_at=now + self.lease_ttl,
                    )
                    self._active.setdefault(state.proxy.key, []).append(lease)
                    return lease
                remaining = None if deadline is None else deadline - now
                if remaining is not None and remaining <= 0:
                    raise NoProxyAvailable("no proxy available before borrow timeout")
                self._cond.wait(timeout=remaining)

    def release(
        self,
        lease: Lease,
        success: bool | None = None,
        latency_ms: float | None = None,
    ) -> None:
        with self._cond:
            if lease.released:
                return
            lease.released = True
            leases = self._active.get(lease.proxy.key)
            if leases and lease in leases:
                leases.remove(lease)
            if not leases:
                self._active.pop(lease.proxy.key, None)
            if success is True:
                self.pool.report_success(lease.proxy, latency_ms)
            elif success is False:
                self.pool.report_failure(lease.proxy, "lease reported failure")
            self._cond.notify_all()

    def report_healthy(self, lease: Lease, latency_ms: float | None = None) -> None:
        """Record a successful request on a still-held lease without releasing it."""
        with self._cond:
            if lease.released:
                return
            self.pool.report_success(lease.proxy, latency_ms)

    @contextmanager
    def lease(self, timeout: float | None = None, exclude: set[str] | None = None, country: str | None = None):
        lease = self.borrow(timeout=timeout, exclude=exclude, country=country)
        try:
            yield lease
        except BaseException:
            self.release(lease, success=False)
            raise
        else:
            self.release(lease)

    def active_leases(self) -> dict[str, int]:
        with self._cond:
            return {key: len(leases) for key, leases in self._active.items()}
