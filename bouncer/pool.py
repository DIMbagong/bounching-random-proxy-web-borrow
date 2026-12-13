"""Thread-safe proxy pool with health state, backoff bans, and selection strategies."""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field
from enum import Enum

from .models import Proxy


class Strategy(str, Enum):
    RANDOM = "random"
    ROUND_ROBIN = "round-robin"
    LEAST_FAIL = "least-fail"


class NoProxyAvailable(RuntimeError):
    """Raised when every proxy is dead, banned, or excluded."""


class CountryUnavailable(NoProxyAvailable):
    """Raised when proxies are available but none are tagged with the wanted country."""


@dataclass
class ProxyState:
    proxy: Proxy
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    latency_ms: float | None = None
    banned_until: float = 0.0
    alive: bool = True
    last_used: float = 0.0
    last_error: str | None = None

    def available(self, now: float) -> bool:
        return self.alive and now >= self.banned_until

    def summary(self) -> dict:
        return {
            "proxy": self.proxy.masked,
            "alive": self.alive,
            "successes": self.successes,
            "failures": self.failures,
            "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None,
            "last_error": self.last_error,
        }


class ProxyPool:
    """Keeps one :class:`ProxyState` per proxy and hands them out by strategy.

    Failures put a proxy on an exponential cooldown instead of dropping it:
    a flaky proxy recovers on its own once the ban expires.
    """

    def __init__(
        self,
        proxies: tuple[Proxy, ...] | list[Proxy] = (),
        strategy: Strategy | str = Strategy.RANDOM,
        cooldown_base: float = 5.0,
        cooldown_max: float = 300.0,
        seed: int | None = None,
    ) -> None:
        self.strategy = Strategy(strategy)
        self.cooldown_base = cooldown_base
        self.cooldown_max = cooldown_max
        self._lock = threading.Lock()
        self._states: dict[str, ProxyState] = {}
        self._rr_index = 0
        self._rng = random.Random(seed)
        for proxy in proxies:
            self.add(proxy)

    # ---------------------------------------------------------------- inventory
    def add(self, proxy: Proxy) -> ProxyState:
        with self._lock:
            return self._states.setdefault(proxy.key, ProxyState(proxy=proxy))

    def extend(self, proxies) -> None:
        for proxy in proxies:
            self.add(proxy)

    def __len__(self) -> int:
        return len(self._states)

    def __iter__(self):
        return iter(self._states.values())

    @property
    def proxies(self) -> list[Proxy]:
        return [state.proxy for state in self._states.values()]

    # --------------------------------------------------------------- selection
    def available(self) -> list[ProxyState]:
        now = time.monotonic()
        with self._lock:
            return [state for state in self._states.values() if state.available(now)]

    def acquire(
        self,
        exclude: set[str] | None = None,
        country: str | None = None,
    ) -> ProxyState:
        exclude = exclude or set()
        want = country.upper() if country else None
        with self._lock:
            now = time.monotonic()
            candidates = [
                state
                for state in self._states.values()
                if state.available(now) and state.proxy.key not in exclude
            ]
            if want:
                scoped = [s for s in candidates if (s.proxy.country or "").upper() == want]
                if not scoped and candidates:
                    raise CountryUnavailable(
                        f"no proxy in country {want} "
                        f"({len(candidates)} available elsewhere: "
                        f"{sorted({s.proxy.country or '?' for s in candidates})})"
                    )
                candidates = scoped
            if not candidates:
                banned = sum(1 for s in self._states.values() if s.alive and s.banned_until > now)
                dead = sum(1 for s in self._states.values() if not s.alive)
                raise NoProxyAvailable(
                    f"no proxy available ({len(self._states)} total, {banned} cooling down, {dead} dead)"
                )
            if self.strategy is Strategy.ROUND_ROBIN:
                state = candidates[self._rr_index % len(candidates)]
                self._rr_index += 1
            elif self.strategy is Strategy.LEAST_FAIL:
                state = min(
                    candidates,
                    key=lambda s: (s.consecutive_failures, s.failures, s.last_used),
                )
            else:
                state = self._rng.choice(candidates)
            state.last_used = now
            return state

    # ------------------------------------------------------------------ health
    def report_success(self, proxy: Proxy, latency_ms: float | None = None) -> None:
        with self._lock:
            state = self._states.get(proxy.key)
            if state is None:
                return
            state.successes += 1
            state.consecutive_failures = 0
            state.banned_until = 0.0
            state.alive = True
            state.last_error = None
            if latency_ms is not None:
                state.latency_ms = latency_ms

    def report_failure(self, proxy: Proxy, reason: str = "") -> float:
        """Ban the proxy for an exponentially growing cooldown. Returns the ban seconds."""
        with self._lock:
            state = self._states.get(proxy.key)
            if state is None:
                return 0.0
            state.failures += 1
            state.consecutive_failures += 1
            state.last_error = reason or "unknown error"
            delay = min(
                self.cooldown_max,
                self.cooldown_base * (2 ** (state.consecutive_failures - 1)),
            )
            delay *= 1 + self._rng.random() * 0.25
            state.banned_until = time.monotonic() + delay
            return delay

    def report_dead(self, proxy: Proxy, reason: str = "") -> None:
        with self._lock:
            state = self._states.get(proxy.key)
            if state is None:
                return
            state.alive = False
            state.last_error = reason or "health check failed"

    # ------------------------------------------------------------------- stats
    def stats(self) -> dict:
        now = time.monotonic()
        with self._lock:
            states = list(self._states.values())
            return {
                "total": len(states),
                "alive": sum(1 for s in states if s.alive),
                "available": sum(1 for s in states if s.available(now)),
                "cooling_down": sum(1 for s in states if s.alive and s.banned_until > now),
                "dead": sum(1 for s in states if not s.alive),
                "successes": sum(s.successes for s in states),
                "failures": sum(s.failures for s in states),
                "per_proxy": [s.summary() for s in states],
            }
