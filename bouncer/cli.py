"""Command line interface: bouncer check | fetch | loop | borrow | parse | source | serve."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .fetcher import ProxyBouncer
from .health import check_pool
from .loader import dedupe, load_proxies
from .pool import ProxyPool, Strategy


def _load(path: str, country: str | None = None) -> list:
    from pathlib import Path

    if Path(path).expanduser().suffix == ".vault":
        import getpass

        from .vault import load_vault

        passphrase = os.environ.get("BOUNCER_VAULT_PASSPHRASE") or getpass.getpass("vault passphrase: ")
        return dedupe(load_vault(path, passphrase))
    return dedupe(load_proxies(path, default_country=country, skip_invalid=True))


def cmd_vault(args: argparse.Namespace) -> int:
    import getpass

    from .vault import load_vault, save_vault

    passphrase = os.environ.get("BOUNCER_VAULT_PASSPHRASE") or getpass.getpass("vault passphrase: ")
    if args.vault_action == "init":
        proxies = dedupe(load_proxies(args.proxies, default_country=args.country, skip_invalid=True))
        count = save_vault(args.out, proxies, passphrase)
        print(f"vault written: {args.out} ({count} proxies, encrypted)")
    elif args.vault_action == "list":
        proxies = load_vault(args.file, passphrase)
        for proxy in proxies:
            print(f"{proxy.masked} country={proxy.country}")
        print(f"{len(proxies)} proxies")
    elif args.vault_action == "add":
        proxies = dedupe(load_vault(args.file, passphrase) + load_proxies(args.proxies, skip_invalid=True))
        count = save_vault(args.file, proxies, passphrase)
        print(f"vault updated: {args.file} ({count} proxies)")
    return 0


def _add_bounce_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--country", help="only use exits tagged with this country (e.g. US, ID, SG)")
    p.add_argument("--countries", help="rotate randomly between these countries (comma list, e.g. US,SG,ID)")
    p.add_argument("--interval", type=float, default=0.0, help="seconds between requests before bouncing")
    p.add_argument("--borrow-count", type=int, default=1, help="how many exits to pin/borrow at once")
    p.add_argument("--reuses", type=int, default=1, help="requests per pinned exit before recycling (0 = until TTL)")
    p.add_argument("--pin-ttl", type=float, default=120.0, help="max seconds an exit may stay pinned")
    p.add_argument("--direct-fallback", action="store_true", help="use the direct connection when no proxy is available")
    p.add_argument("--stateless", action="store_true", help="do not keep cookies between requests")


def _bouncer_kwargs(args: argparse.Namespace) -> dict:
    return {
        "country": args.country,
        "countries": args.countries,
        "interval": args.interval,
        "borrow_count": args.borrow_count,
        "max_reuses": args.reuses,
        "pin_ttl": args.pin_ttl,
        "direct_fallback": args.direct_fallback,
        "stateless": args.stateless,
    }


def cmd_check(args: argparse.Namespace) -> int:
    proxies = _load(args.proxies, args.country)
    pool = ProxyPool(proxies)
    results = check_pool(
        pool,
        check_url=args.check_url,
        workers=args.workers,
        timeout=args.timeout,
        drop_dead=not args.keep_dead,
    )
    alive = [entry for entry in results if entry.get("alive")]
    if args.json:
        print(json.dumps({"alive": alive, "all": results}, indent=2))
    else:
        print(f"checked {len(results)} proxies -> {len(alive)} alive")
        for entry in sorted(alive, key=lambda e: e.get("latency_ms") or 1e9):
            print(f"  {entry['proxy']:<45} {entry['latency_ms']:>8.1f} ms  exit={entry.get('exit_ip')}")
        for entry in results:
            if not entry.get("alive"):
                print(f"  DEAD {entry['proxy']:<40} {entry.get('error', '')}")
    return 0 if alive else 1


def _print_result(result, limit: int) -> None:
    print(f"{result.status} {result.url} ({result.elapsed_ms:.0f} ms, {len(result.attempts)} attempts)")
    for attempt in result.attempts:
        print(
            f"  proxy={attempt.get('proxy')} country={attempt.get('country')} "
            f"status={attempt.get('status')} error={attempt.get('error')}"
        )
    if result.ok and limit:
        print(result.text(limit=limit))


def cmd_fetch(args: argparse.Namespace) -> int:
    with ProxyBouncer(
        _load(args.proxies, args.country),
        strategy=args.strategy,
        retries=args.retries,
        timeout=args.timeout,
        ban_on_status=args.ban_on_status,
        **_bouncer_kwargs(args),
    ) as bouncer:
        result = bouncer.fetch(args.url, method=args.method)
        if args.json:
            print(json.dumps({**result.summary(), "attempts": result.attempts, "pinned": bouncer.pinned()}, indent=2))
        else:
            _print_result(result, args.limit)
        return 0 if result.ok else 2


def cmd_loop(args: argparse.Namespace) -> int:
    urls = list(args.urls) or [args.url] if args.url else list(args.urls)
    if not urls:
        print("loop needs at least one URL", file=sys.stderr)
        return 1
    repeats = max(1, args.repeats)
    targets = urls * repeats
    ok = 0
    with ProxyBouncer(
        _load(args.proxies, args.country),
        strategy=args.strategy,
        retries=args.retries,
        timeout=args.timeout,
        ban_on_status=args.ban_on_status,
        **_bouncer_kwargs(args),
    ) as bouncer:
        for i, url in enumerate(targets, 1):
            result = bouncer.fetch(url, method=args.method)
            ok += result.ok
            print(
                f"[{i:>3}/{len(targets)}] {result.status} {url} "
                f"proxy={result.proxy} country={result.country} {result.elapsed_ms:.0f} ms"
            )
            if args.show_pins:
                print(f"        pinned={bouncer.pinned()}")
        print(f"done: {ok}/{len(targets)} ok, {bouncer.total_requests} requests total")
    return 0 if ok == len(targets) else 2


def cmd_borrow(args: argparse.Namespace) -> int:
    pool = ProxyPool(_load(args.proxies, args.country), strategy=args.strategy)
    from .borrow import BorrowManager

    manager = BorrowManager(pool, lease_ttl=args.ttl)
    leases = []
    for _ in range(args.count):
        lease = manager.borrow(timeout=args.timeout, country=args.country)
        leases.append(lease)
        print(f"borrowed {lease.proxy.masked} country={lease.proxy.country} for {lease.remaining:.0f}s")
    print(f"holding {len(leases)} leases for {args.hold}s (release after)")
    time.sleep(args.hold)
    for lease in leases:
        manager.release(lease, success=True)
    print("released")
    return 0


def cmd_parse(args: argparse.Namespace) -> int:
    for proxy in _load(args.proxies, args.country):
        print(proxy.url if args.show_credentials else f"{proxy.masked} country={proxy.country}")
    return 0


def cmd_source(args: argparse.Namespace) -> int:
    from .sourcing import harvest, refresh_file

    if args.out:
        report = refresh_file(
            args.out,
            check_url=args.check_url,
            max_check=args.max_check,
            workers=args.workers,
            timeout=args.timeout,
            geotag=args.geotag,
            reject_transparent=not args.keep_transparent,
        )
        print(f"wrote {report.alive} alive proxies to {args.out}  {report.summary()}")
        for entry in report.alive_proxies[: args.show]:
            print(f"  {entry['proxy']:<45} country={entry.get('country')}")
        return 0 if report.alive else 1

    report = harvest(
        check_url=args.check_url,
        max_check=args.max_check,
        workers=args.workers,
        timeout=args.timeout,
        geotag=args.geotag,
        reject_transparent=not args.keep_transparent,
    )
    print("summary:", report.summary())
    for entry in sorted(report.alive_proxies, key=lambda e: e.get("latency_ms") or 1e9)[: args.show]:
        print(
            f"  {entry['proxy']:<45} {entry['latency_ms']:>8.1f} ms "
            f"country={entry.get('country')} exit={entry.get('exit_ip')}"
        )
    return 0 if report.alive else 1


def cmd_serve(args: argparse.Namespace) -> int:
    from .server import run

    proxies = _load(args.proxies, args.country)
    run(
        proxies,
        host=args.host,
        port=args.port,
        country=args.country,
        countries=args.countries,
        interval=args.interval,
        borrow_count=args.borrow_count,
        reuses=args.reuses,
        direct_fallback=args.direct_fallback,
        autosource=args.autosource,
        source_every=args.source_every,
        token=args.token,
        allow_remote=args.allow_remote,
        allowlist=args.allowlist,
        max_tunnels=args.max_tunnels,
        fetch_workers=args.fetch_workers,
        quiet=args.quiet,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bouncer", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--proxies", required=True, help="proxy list file, one proxy per line")
        p.add_argument("--strategy", default=Strategy.RANDOM.value, choices=[s.value for s in Strategy])
        p.add_argument("--timeout", type=float, default=15.0)

    p_check = sub.add_parser("check", help="health check every proxy and report exit IP")
    common(p_check)
    p_check.add_argument("--country", help="only check entries with this country tag")
    p_check.add_argument("--check-url", default="https://httpbin.org/ip")
    p_check.add_argument("--workers", type=int, default=16)
    p_check.add_argument("--keep-dead", action="store_true")
    p_check.add_argument("--json", action="store_true")
    p_check.set_defaults(func=cmd_check)

    p_fetch = sub.add_parser("fetch", help="fetch one URL through a bouncing proxy")
    common(p_fetch)
    _add_bounce_options(p_fetch)
    p_fetch.add_argument("url")
    p_fetch.add_argument("--method", default="GET")
    p_fetch.add_argument("--retries", type=int, default=3)
    p_fetch.add_argument("--ban-on-status", action="store_true")
    p_fetch.add_argument("--limit", type=int, default=2000)
    p_fetch.add_argument("--json", action="store_true")
    p_fetch.set_defaults(func=cmd_fetch)

    p_loop = sub.add_parser("loop", help="fetch URLs repeatedly, bouncing by interval/reuse rules")
    common(p_loop)
    _add_bounce_options(p_loop)
    p_loop.add_argument("urls", nargs="*", help="URLs to fetch")
    p_loop.add_argument("--url", help="single URL shortcut")
    p_loop.add_argument("--repeats", type=int, default=1, help="loop the URL list this many times")
    p_loop.add_argument("--method", default="GET")
    p_loop.add_argument("--retries", type=int, default=3)
    p_loop.add_argument("--ban-on-status", action="store_true")
    p_loop.add_argument("--show-pins", action="store_true")
    p_loop.set_defaults(func=cmd_loop)

    p_borrow = sub.add_parser("borrow", help="hold exclusive leases on proxies")
    common(p_borrow)
    p_borrow.add_argument("--country", help="only borrow exits with this country tag")
    p_borrow.add_argument("--count", type=int, default=1)
    p_borrow.add_argument("--ttl", type=float, default=60.0)
    p_borrow.add_argument("--hold", type=float, default=0.0)
    p_borrow.set_defaults(func=cmd_borrow)

    p_parse = sub.add_parser("parse", help="normalize and print a proxy list")
    p_parse.add_argument("--proxies", required=True)
    p_parse.add_argument("--country", help="default country tag for every line")
    p_parse.add_argument("--show-credentials", action="store_true")
    p_parse.set_defaults(func=cmd_parse)

    p_vault = sub.add_parser("vault", help="encrypted credential store for authenticated proxies")
    vault_sub = p_vault.add_subparsers(dest="vault_action", required=True)
    v_init = vault_sub.add_parser("init", help="create a vault from a proxy list")
    v_init.add_argument("--proxies", required=True)
    v_init.add_argument("--out", required=True)
    v_init.add_argument("--country")
    v_list = vault_sub.add_parser("list", help="list proxies in a vault (masked)")
    v_list.add_argument("--file", required=True)
    v_add = vault_sub.add_parser("add", help="add proxies from a list to an existing vault")
    v_add.add_argument("--file", required=True)
    v_add.add_argument("--proxies", required=True)
    p_vault.set_defaults(func=cmd_vault)

    p_source = sub.add_parser("source", help="harvest public proxy lists and validate them (no paid proxy)")
    p_source.add_argument("--out", help="write alive proxies to this file (default: just print)")
    p_source.add_argument("--check-url", default="http://httpbin.org/ip")
    p_source.add_argument("--max-check", type=int, default=150, help="max candidates to validate (0 = all)")
    p_source.add_argument("--workers", type=int, default=32)
    p_source.add_argument("--timeout", type=float, default=8.0)
    p_source.add_argument("--geotag", action="store_true", help="resolve each exit's country")
    p_source.add_argument("--keep-transparent", action="store_true", help="keep proxies that leak our real IP")
    p_source.add_argument("--show", type=int, default=10)
    p_source.set_defaults(func=cmd_source)

    p_serve = sub.add_parser("serve", help="run a local bouncing proxy gateway on 127.0.0.1")
    common(p_serve)
    _add_bounce_options(p_serve)
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8899)
    p_serve.add_argument("--token", help="require this token from clients (Proxy-Authorization / X-Bouncer-Token)")
    p_serve.add_argument("--allow-remote", action="store_true", help="allow binding beyond loopback (needs --token)")
    p_serve.add_argument("--allowlist", help="comma-separated domains the gateway may reach (default: any)")
    p_serve.add_argument("--max-tunnels", type=int, default=64, help="max concurrent CONNECT tunnels")
    p_serve.add_argument("--fetch-workers", type=int, default=16, help="parallel workers for HTTP forwarding")
    p_serve.add_argument("--quiet", action="store_true", help="disable the access log")
    p_serve.add_argument("--autosource", action="store_true", help="harvest public lists when the pool runs dry")
    p_serve.add_argument("--source-every", type=float, default=120.0, help="seconds between auto-source runs")
    p_serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
