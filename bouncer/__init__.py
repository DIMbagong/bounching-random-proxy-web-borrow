"""Bounching Random Proxy Web Borrow - rotated, borrowed web exits."""

from .borrow import BorrowManager, Lease
from .fetcher import FetchResult, ProxyBouncer
from .health import check_pool, check_proxy
from .loader import dedupe, export_proxies, load_proxies, parse_proxy_lines
from .models import Proxy
from .pool import NoProxyAvailable, ProxyPool, ProxyState, Strategy

__version__ = "1.0.0"

__all__ = [
    "BorrowManager",
    "FetchResult",
    "Lease",
    "NoProxyAvailable",
    "Proxy",
    "ProxyBouncer",
    "ProxyPool",
    "ProxyState",
    "Strategy",
    "check_pool",
    "check_proxy",
    "dedupe",
    "export_proxies",
    "load_proxies",
    "parse_proxy_lines",
    "__version__",
]
