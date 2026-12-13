"""Check every proxy for liveness and record exit IP + latency back into the pool."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from .pool import ProxyPool


def check_proxy(
    pool: ProxyPool,
    proxy,
    check_url: str = "https://httpbin.org/ip",
    timeout: float = 10.0,
) -> dict:
    t0 = time.monotonic()
    try:
        resp = requests.get(
            check_url,
            proxies=proxy.requests_proxies(),
            timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (compatible; BouncerHealthCheck/1.0)"},
        )
        latency = (time.monotonic() - t0) * 1000
        if resp.status_code == 200:
            try:
                exit_ip = json.loads(resp.text).get("origin")
            except ValueError:
                exit_ip = None
            pool.report_success(proxy, latency_ms=latency)
            return {"proxy": proxy.masked, "alive": True, "latency_ms": round(latency, 1), "exit_ip": exit_ip}
        pool.report_failure(proxy, reason=f"HTTP {resp.status_code}")
        return {"proxy": proxy.masked, "alive": False, "error": f"HTTP {resp.status_code}"}
    except requests.RequestException as exc:
        pool.report_failure(proxy, reason=type(exc).__name__)
        return {"proxy": proxy.masked, "alive": False, "error": f"{type(exc).__name__}: {exc}"}


def check_pool(
    pool: ProxyPool,
    check_url: str = "https://httpbin.org/ip",
    workers: int = 16,
    timeout: float = 10.0,
    drop_dead: bool = True,
) -> list[dict]:
    results: list[dict] = []
    lock = threading.Lock()

    def run(proxy):
        entry = check_proxy(pool, proxy, check_url=check_url, timeout=timeout)
        if drop_dead and not entry.get("alive"):
            pool.report_dead(proxy, reason=entry.get("error", "health check failed"))
        with lock:
            results.append(entry)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(run, proxy) for proxy in pool.proxies]
        for future in as_completed(futures):
            future.result()
    return results
