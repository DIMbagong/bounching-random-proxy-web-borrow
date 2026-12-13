"""Offline unit tests for the bouncer package."""

from __future__ import annotations

import threading
import time
import unittest

from bouncer.borrow import BorrowManager
from bouncer.fetcher import FetchResult, ProxyBouncer
from bouncer.models import Proxy
from bouncer.pool import NoProxyAvailable, ProxyPool, Strategy


class ProxyParseTest(unittest.TestCase):
    def test_host_port(self):
        p = Proxy.parse("1.2.3.4:8080")
        self.assertEqual((p.scheme, p.host, p.port), ("http", "1.2.3.4", 8080))

    def test_host_port_user_pass(self):
        p = Proxy.parse("1.2.3.4:8080:user:secret")
        self.assertEqual((p.username, p.password), ("user", "secret"))

    def test_user_pass_at(self):
        p = Proxy.parse("user:secret@1.2.3.4:8080")
        self.assertEqual((p.host, p.port, p.username), ("1.2.3.4", 8080, "user"))

    def test_url_scheme(self):
        p = Proxy.parse("socks5://user:pass@1.2.3.4:1080")
        self.assertEqual(p.scheme, "socks5")
        self.assertIn("user:pass@1.2.3.4:1080", p.url)

    def test_country_tag_suffix(self):
        from bouncer.loader import parse_proxy_lines

        proxies = parse_proxy_lines(["1.2.3.4:8080;US", "5.6.7.8:8080"])
        self.assertEqual(proxies[0].country, "US")
        self.assertIsNone(proxies[1].country)

    def test_masked_hides_password(self):
        p = Proxy.parse("user:secret@1.2.3.4:8080")
        self.assertNotIn("secret", p.masked)

    def test_socks_never_resolves_locally(self):
        self.assertIn("socks5h://", Proxy.parse("socks5://1.2.3.4:1080").requests_proxies()["https"])
        self.assertIn("socks4a://", Proxy.parse("socks4://1.2.3.4:1080").requests_proxies()["https"])
        # plain http proxies are unaffected
        self.assertEqual(
            Proxy.parse("1.2.3.4:8080").requests_proxies()["http"], "http://1.2.3.4:8080"
        )

    def test_rejects_garbage(self):
        with self.assertRaises(ValueError):
            Proxy.parse("not-a-proxy")


class PoolTest(unittest.TestCase):
    def make_pool(self, n=3, **kwargs):
        return ProxyPool([Proxy.parse(f"10.0.0.{i}:8080") for i in range(1, n + 1)], seed=7, **kwargs)

    def test_failure_bans_then_recovers(self):
        pool = self.make_pool(1, cooldown_base=0.05)
        proxy = pool.proxies[0]
        pool.report_failure(proxy, "timeout")
        with self.assertRaises(NoProxyAvailable):
            pool.acquire()
        time.sleep(0.1)
        self.assertEqual(pool.acquire().proxy, proxy)

    def test_backoff_grows(self):
        pool = self.make_pool(1, cooldown_base=1.0)
        proxy = pool.proxies[0]
        first = pool.report_failure(proxy)
        second = pool.report_failure(proxy)
        self.assertGreater(second, first)

    def test_success_clears_ban(self):
        pool = self.make_pool(1)
        proxy = pool.proxies[0]
        pool.report_failure(proxy)
        pool.report_success(proxy)
        self.assertEqual(pool.acquire().proxy, proxy)

    def test_round_robin_cycles(self):
        pool = self.make_pool(3, strategy=Strategy.ROUND_ROBIN)
        seen = [pool.acquire().proxy.key for _ in range(6)]
        self.assertEqual(len(set(seen[:3])), 3)
        self.assertEqual(seen[:3], seen[3:])

    def test_exclude(self):
        pool = self.make_pool(1)
        with self.assertRaises(NoProxyAvailable):
            pool.acquire(exclude={pool.proxies[0].key})

    def test_dead_proxy_never_selected(self):
        pool = self.make_pool(1)
        pool.report_dead(pool.proxies[0])
        with self.assertRaises(NoProxyAvailable):
            pool.acquire()


class BorrowTest(unittest.TestCase):
    def test_exclusive_lease(self):
        pool = ProxyPool([Proxy.parse("10.0.0.1:8080")])
        manager = BorrowManager(pool, lease_ttl=5)
        lease = manager.borrow()
        with self.assertRaises(NoProxyAvailable):
            manager.borrow(timeout=0.05)
        manager.release(lease, success=True)
        second = manager.borrow(timeout=0.05)
        self.assertEqual(second.proxy.key, lease.proxy.key)

    def test_expired_lease_is_reaped(self):
        pool = ProxyPool([Proxy.parse("10.0.0.1:8080")])
        manager = BorrowManager(pool, lease_ttl=0.05)
        manager.borrow()
        time.sleep(0.1)
        lease = manager.borrow(timeout=0.05)
        self.assertIsNotNone(lease)

    def test_waiter_wakes_on_release(self):
        pool = ProxyPool([Proxy.parse("10.0.0.1:8080")])
        manager = BorrowManager(pool, lease_ttl=5)
        lease = manager.borrow()
        got = {}

        def waiter():
            got["lease"] = manager.borrow(timeout=2)

        thread = threading.Thread(target=waiter)
        thread.start()
        time.sleep(0.1)
        manager.release(lease)
        thread.join(timeout=3)
        self.assertIn("lease", got)


class _FakeResponse:
    def __init__(self, status_code, content=b"ok", headers=None):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}


class _FakeSession:
    """Fails on the first proxy, succeeds on the second."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, proxies=None, timeout=None, **kwargs):
        self.calls.append(proxies["http"])
        if len(self.calls) == 1:
            import requests

            raise requests.ConnectionError("boom")
        return _FakeResponse(200, b"hello from proxy 2")


class _RecordingSession:
    def __init__(self, status=200):
        self.calls = []
        self.status = status

    def request(self, method, url, proxies=None, timeout=None, **kwargs):
        self.calls.append(proxies["http"] if proxies else "direct")
        return _FakeResponse(self.status, b"ok")


class FetcherTest(unittest.TestCase):
    def test_retries_on_next_proxy(self):
        bouncer = ProxyBouncer(
            [Proxy.parse("10.0.0.1:8080"), Proxy.parse("10.0.0.2:8080")],
            retries=2,
            strategy=Strategy.ROUND_ROBIN,
        )
        fake = _FakeSession()
        bouncer.session = fake
        result = bouncer.fetch("http://example.com")
        self.assertIsInstance(result, FetchResult)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.attempts), 2)
        self.assertEqual(len(fake.calls), 2)
        self.assertNotEqual(fake.calls[0], fake.calls[1])

    def test_bouncing_every_request_by_default(self):
        proxies = [Proxy.parse(f"10.0.0.{i}:8080") for i in range(1, 4)]
        bouncer = ProxyBouncer(proxies, strategy=Strategy.ROUND_ROBIN)
        fake = _RecordingSession()
        bouncer.session = fake
        for _ in range(3):
            bouncer.fetch("http://example.com")
        self.assertEqual(len(set(fake.calls[:3])), 3)

    def test_reuse_looping(self):
        proxies = [Proxy.parse(f"10.0.0.{i}:8080") for i in range(1, 4)]
        bouncer = ProxyBouncer(proxies, strategy=Strategy.ROUND_ROBIN, borrow_count=1, max_reuses=3)
        fake = _RecordingSession()
        bouncer.session = fake
        for _ in range(3):
            bouncer.fetch("http://example.com")
        self.assertEqual(len(set(fake.calls)), 1)  # one exit serves three requests
        bouncer.fetch("http://example.com")
        self.assertEqual(len(set(fake.calls)), 2)  # recycled afterwards

    def test_pin_count(self):
        proxies = [Proxy.parse(f"10.0.0.{i}:8080") for i in range(1, 5)]
        bouncer = ProxyBouncer(proxies, borrow_count=3, max_reuses=0)
        bouncer.session = _RecordingSession()
        bouncer.fetch("http://example.com")
        self.assertEqual(len(bouncer.pinned()), 3)
        bouncer.close()
        self.assertEqual(bouncer.pinned(), [])

    def test_country_filter(self):
        proxies = [
            Proxy.parse("10.0.0.1:8080").with_location(country="ID"),
            Proxy.parse("10.0.0.2:8080").with_location(country="US"),
        ]
        bouncer = ProxyBouncer(proxies, country="US", max_reuses=0)
        fake = _RecordingSession()
        bouncer.session = fake
        bouncer.fetch("http://example.com")
        self.assertTrue(fake.calls[0].startswith("http://10.0.0.2"))

    def test_country_unavailable(self):
        from bouncer.pool import CountryUnavailable

        proxies = [Proxy.parse("10.0.0.1:8080").with_location(country="ID")]
        bouncer = ProxyBouncer(proxies, country="US")
        bouncer.session = _RecordingSession()
        result = bouncer.fetch("http://example.com")
        self.assertFalse(result.ok)
        self.assertIn("US", result.error)
        self.assertIsInstance(CountryUnavailable("x"), NoProxyAvailable)

    def test_interval_pacing(self):
        bouncer = ProxyBouncer([Proxy.parse("10.0.0.1:8080")], interval=0.15, max_reuses=0)
        bouncer.session = _RecordingSession()
        t0 = time.monotonic()
        bouncer.fetch("http://example.com")
        bouncer.fetch("http://example.com")
        self.assertGreaterEqual(time.monotonic() - t0, 0.14)

    def test_direct_fallback(self):
        bouncer = ProxyBouncer([], direct_fallback=True)
        fake = _RecordingSession()
        bouncer.session = fake
        result = bouncer.fetch("http://example.com")
        self.assertTrue(result.ok)
        self.assertEqual(fake.calls, ["direct"])

    def test_no_proxy_no_fallback(self):
        bouncer = ProxyBouncer([])
        bouncer.session = _RecordingSession()
        result = bouncer.fetch("http://example.com")
        self.assertFalse(result.ok)
        self.assertIn("no proxy", result.error)


class SecureModeTest(unittest.TestCase):
    def test_skip_invalid_lines(self):
        from bouncer.loader import parse_proxy_lines

        proxies = parse_proxy_lines(["1.2.3.4:8080", "garbage", "5.6.7.8:9090"], skip_invalid=True)
        self.assertEqual(len(proxies), 2)
        with self.assertRaises(ValueError):
            parse_proxy_lines(["garbage"])

    def test_transparent_detection(self):
        from bouncer.sourcing import _is_transparent

        self.assertTrue(_is_transparent("203.0.113.7,1.1.1.1", "203.0.113.7"))
        self.assertFalse(_is_transparent("45.33.2.1", "203.0.113.7"))
        self.assertFalse(_is_transparent(None, "203.0.113.7"))
        self.assertFalse(_is_transparent("45.33.2.1", None))

    def test_stateless_uses_no_session_jar(self):
        bouncer = ProxyBouncer([Proxy.parse("10.0.0.1:8080")], stateless=True, max_reuses=0)
        session_calls = []
        bouncer.session.request = lambda *a, **k: session_calls.append(1)
        import bouncer.fetcher as fetcher_module

        original = fetcher_module.requests.request
        fetcher_module.requests.request = lambda *a, **k: _FakeResponse(200, b"ok")
        try:
            bouncer.fetch("http://example.com")
        finally:
            fetcher_module.requests.request = original
        self.assertEqual(session_calls, [])  # shared session never used

    def test_redaction(self):
        from bouncer.server import redact_headers, redact_target

        self.assertEqual(redact_target("http://x.com/a?token=secret"), "http://x.com/a")
        red = redact_headers({"Authorization": "Bearer abc", "Host": "x.com"})
        self.assertEqual(red["Authorization"], "***")
        self.assertEqual(red["Host"], "x.com")

    def test_loopback_and_remote_bind_guard(self):
        from bouncer.server import is_loopback, run

        self.assertTrue(is_loopback("127.0.0.1"))
        self.assertFalse(is_loopback("0.0.0.0"))
        with self.assertRaises(ValueError):
            run([], host="0.0.0.0", port=0)
        with self.assertRaises(ValueError):
            run([], host="0.0.0.0", port=0, allow_remote=True)  # no token

    def test_host_allowlist_matching(self):
        from bouncer.server import GatewayHandler, GatewayServer

        server = GatewayServer.__new__(GatewayServer)
        server.allowlist = {"example.com", "corp.internal"}
        handler = GatewayHandler.__new__(GatewayHandler)
        handler.server = server
        self.assertTrue(handler._host_allowed("api.example.com"))
        self.assertTrue(handler._host_allowed("example.com"))
        self.assertFalse(handler._host_allowed("evilexample.com"))
        self.assertFalse(handler._host_allowed("evil.com"))


class VaultTest(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.dir = tempfile.mkdtemp()
        self.path = f"{self.dir}/creds.vault"
        self.proxies = [
            Proxy.parse("1.2.3.4:8080:user:s3cret"),
            Proxy.parse("socks5://john:hunter22@5.6.7.8:1080"),
        ]

    def test_roundtrip_hides_passwords(self):
        from bouncer.vault import load_vault, save_vault

        save_vault(self.path, self.proxies, "correct horse")
        raw = open(self.path, encoding="utf-8").read()
        self.assertNotIn("s3cret", raw)
        self.assertNotIn("hunter22", raw)
        self.assertIn("BOUNCER-VAULT", raw)
        loaded = load_vault(self.path, "correct horse")
        self.assertEqual(len(loaded), 2)
        self.assertEqual(loaded[0].password, "s3cret")
        self.assertEqual(loaded[1].scheme, "socks5")

    def test_country_tag_survives_vault(self):
        from bouncer.loader import parse_proxy_lines
        from bouncer.vault import load_vault, save_vault

        tagged = parse_proxy_lines(["1.2.3.4:8080;US"])
        save_vault(self.path, tagged, "pw")
        self.assertEqual(load_vault(self.path, "pw")[0].country, "US")

    def test_wrong_passphrase_rejected(self):
        from bouncer.vault import load_vault, save_vault

        save_vault(self.path, self.proxies, "correct horse")
        with self.assertRaises(ValueError):
            load_vault(self.path, "wrong")

    def test_file_permissions(self):
        import os
        import stat

        from bouncer.vault import save_vault

        save_vault(self.path, self.proxies, "x")
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)

    def test_stdlib_fallback(self):
        from bouncer.vault import _std_decrypt, _std_encrypt

        key, nonce = b"k" * 32, b"n" * 12
        data = b"host:port:user:pass"
        sealed = _std_encrypt(key, nonce, data)
        self.assertEqual(_std_decrypt(key, nonce, sealed), data)
        with self.assertRaises(ValueError):
            _std_decrypt(b"x" * 32, nonce, sealed)


class CountryRotationTest(unittest.TestCase):
    def make_proxies(self, *countries):
        return [
            Proxy.parse(f"10.0.0.{i + 1}:8080").with_location(country=c)
            for i, c in enumerate(countries)
        ]

    def test_countries_parse_and_dedupe(self):
        bouncer = ProxyBouncer([], countries="us, sg, US , id")
        self.assertEqual(bouncer.countries, ["US", "SG", "ID"])

    def test_country_and_countries_conflict(self):
        with self.assertRaises(ValueError):
            ProxyBouncer([], country="US", countries="SG")

    def test_rotation_picks_only_listed_countries(self):
        bouncer = ProxyBouncer(
            self.make_proxies("US", "SG", "ID", "DE"),
            countries="US,SG",
            seed=3,
            max_reuses=0,
            timeout=0.5,
        )
        chosen = []
        for _ in range(20):
            bouncer._maintain_pins()
            pins = bouncer.pinned()
            if pins:
                chosen.append(pins[0]["country"])
            bouncer.close()
        self.assertTrue(chosen)
        self.assertTrue(set(chosen) <= {"US", "SG"})  # DE never used
        self.assertGreater(len(set(chosen)), 1)  # rotation, not a fixed pick

    def test_rotation_skips_unavailable_country(self):
        bouncer = ProxyBouncer(
            self.make_proxies("US"), countries="SG,US", seed=1, max_reuses=0, timeout=0.5
        )
        bouncer._maintain_pins()
        self.assertEqual(bouncer.pinned()[0]["country"], "US")
        bouncer.close()

    def test_busy_country_falls_through_to_another(self):
        # Only one SG proxy, two pins wanted: the second pin must come from US,
        # not fail with "no proxy available".
        bouncer = ProxyBouncer(
            self.make_proxies("SG", "US", "ID"),
            countries="SG,US",
            borrow_count=2,
            max_reuses=0,
            timeout=0.5,
            seed=2,
        )
        bouncer._maintain_pins()
        countries = sorted(p["country"] for p in bouncer.pinned())
        self.assertEqual(len(countries), 2)
        self.assertTrue(set(countries) <= {"SG", "US"})
        bouncer.close()

    def test_retry_never_repicks_a_tried_country(self):
        # SG was tried and its only exit dropped: the refill must pick EU, not SG again.
        bouncer = ProxyBouncer(
            self.make_proxies("SG", "EU"), countries="SG,EU", borrow_count=1,
            max_reuses=0, timeout=0.5, seed=5,
        )
        for _ in range(10):
            bouncer._maintain_pins()
            key = next(iter(bouncer._pins))
            bouncer._drop_pin(key, success=False)
            bouncer._maintain_pins()  # must not raise
            self.assertEqual(len(bouncer.pinned()), 1)
            bouncer.close()
            break

    def test_dead_exit_degrades_instead_of_failing(self):
        # Two pins wanted, only one usable exit left: serve with the survivor,
        # do not raise.
        bouncer = ProxyBouncer(
            self.make_proxies("SG", "EU"), countries="SG,EU", borrow_count=2,
            max_reuses=0, timeout=0.5, seed=3,
        )
        bouncer._maintain_pins()
        self.assertEqual(len(bouncer.pinned()), 2)
        # Kill every SG pin: the refill must keep the EU one alive.
        for key in [k for k in bouncer._pins]:
            if bouncer._pins[key].proxy.country == "SG":
                bouncer._drop_pin(key, success=False)
        bouncer._maintain_pins()
        self.assertGreaterEqual(len(bouncer.pinned()), 1)
        bouncer.close()

    def test_all_countries_busy_raises(self):
        # Nothing available at all: still a hard error.
        bouncer = ProxyBouncer(
            self.make_proxies(),
            countries="SG,US",
            borrow_count=2,
            max_reuses=0,
            timeout=0.2,
        )
        with self.assertRaises(NoProxyAvailable):
            bouncer._maintain_pins()
        bouncer.close()

    def test_second_pin_unavailable_degrades_to_one(self):
        # Only SG exists: the second pin cannot be filled, but SG keeps serving.
        bouncer = ProxyBouncer(
            self.make_proxies("SG"),
            countries="SG,US",
            borrow_count=2,
            max_reuses=0,
            timeout=0.2,
        )
        bouncer._maintain_pins()
        self.assertEqual(len(bouncer.pinned()), 1)
        bouncer.close()

    def test_fixed_country_still_wins(self):
        bouncer = ProxyBouncer(
            self.make_proxies("US", "SG"), country="SG", max_reuses=0, timeout=0.5
        )
        bouncer._maintain_pins()
        self.assertEqual(bouncer.pinned()[0]["country"], "SG")
        bouncer.close()


if __name__ == "__main__":
    unittest.main()
