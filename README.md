# Bounching Random Proxy Web Borrow

Rotate, borrow and bounce web requests across a pool of proxies. Each request
leaves through a different exit by default; a borrowed exit is held exclusively
for the duration of a lease, then returned to the pool.

## What it does

- **Parse** proxy lists in every common format (`host:port`, `host:port:user:pass`,
  `user:pass@host:port`, `scheme://user:pass@host:port`), with an optional country tag
  (`host:port;US`) or a default country for the whole file.
- **Rotate** per request with `random`, `round-robin` or `least-fail` strategies.
- **Bounce** on failure: a dead proxy is put on an exponential cooldown and the
  request is retried through the next one.
- **Borrow** a proxy exclusively (lease with TTL) so a multi-step session keeps
  one consistent exit IP while other workers use the rest of the pool.
- **Health check** every proxy in parallel and record exit IP + latency.

## Bounce knobs

| Option | Meaning |
|---|---|
| `--country US` | only use exits tagged with that country |
| `--countries US,SG,ID` | rotate randomly between these countries (mutually exclusive with `--country`) |
| `--interval 2` | seconds between requests (the bouncing interval) |
| `--borrow-count 4` | how many exits are pinned (borrowed) at the same time |
| `--reuses 10` | requests per pinned exit before it is recycled (0 = until TTL) |
| `--pin-ttl 120` | max seconds an exit may stay pinned |
| `--direct-fallback` | use the direct connection when no proxy is available |

`--borrow-count 1 --reuses 1` = new proxy every request.
`--borrow-count 4 --reuses 10` = four exits held, each serves ten requests in turn,
then is recycled and replaced by a fresh one.

`--borrow-count` is a target, not a hard requirement: if a country runs dry the
bouncer keeps serving with the pins that are still alive instead of failing the
request. A dead exit is dropped and the request is retried on the next one; a
country that is busy is skipped for that pick and tried again on the next refill.
A hard `NoProxyAvailable` only happens when nothing is left at all.

Country tags come from the proxy list itself (`host:port;US`) or from `--country`
as a default; without a tag a proxy matches no country filter.

## Quick start

```bash
cd bounching-random-proxy-web-borrow
python3 -m bouncer.cli check --proxies proxies.txt
python3 -m bouncer.cli fetch https://httpbin.org/ip --proxies proxies.txt --retries 3
python3 -m bouncer.cli loop https://httpbin.org/ip --proxies proxies.txt \
    --country US --interval 2 --borrow-count 4 --reuses 10 --show-pins
python3 -m bouncer.cli borrow --proxies proxies.txt --count 2 --ttl 30 --hold 10
```

Proxy list file (`proxies.txt`):

```
# one per line
1.2.3.4:8080
5.6.7.8:3128:user:pass
socks5://user:pass@9.10.11.12:1080
```

## Library

```python
from bouncer import ProxyBouncer, ProxyPool, BorrowManager, load_proxies

proxies = load_proxies("proxies.txt")
bouncer = ProxyBouncer(
    proxies,
    country="US",       # only US-tagged exits
    interval=2.0,       # bounce every 2 seconds
    borrow_count=4,     # pin 4 exits at once
    max_reuses=10,      # each exit serves 10 requests, then is recycled
)
result = bouncer.fetch("https://example.com")
print(result.status, result.proxy, result.country)
bouncer.close()

pool = ProxyPool(proxies)
manager = BorrowManager(pool, lease_ttl=60)
with manager.lease() as lease:
    print("exclusive exit:", lease.proxy.masked)  # do multi-step work here
```

## No paid proxy: self-sourcing

```bash
# harvest public lists, validate, geotag, and save the alive ones
python3 -m bouncer.cli source --out auto-proxies.txt --max-check 150 --geotag

# run a local bouncing gateway - point any tool at 127.0.0.1:8899
python3 -m bouncer.cli serve --proxies auto-proxies.txt --port 8899 \
    --borrow-count 2 --reuses 3 --autosource
```

`serve` is a real local proxy gateway: plain HTTP is forwarded through the
bouncer, HTTPS is tunnelled with CONNECT (raw relay, end-to-end TLS). Every
request leaves through a different borrowed exit. `--autosource` re-harvests
public lists whenever the pool runs dry, so the gateway heals itself.

## Secure mode

Defaults are safe: the gateway binds `127.0.0.1` only and refuses a
non-loopback bind unless you pass `--allow-remote` *and* `--token`.

```bash
python3 -m bouncer.cli serve --proxies auto-proxies.txt --port 8899 \
    --token s3cret --allowlist api.example.com --max-tunnels 32 --quiet
curl -U "bouncer:s3cret" -x http://127.0.0.1:8899 https://api.example.com/
```

- `--token` - clients must send it (`-U user:token`, `Proxy-Authorization`, or `X-Bouncer-Token`)
- `--allowlist` - only these domains (and subdomains) are reachable
- `--max-tunnels` - cap on concurrent CONNECT tunnels
- `--fetch-workers` - parallel workers for HTTP forwarding (slow proxies no longer pin a thread each)
- `--quiet` - no access log; the log is redacted by default (no query strings, no credentials)
- `--stateless` on `fetch`/`loop` - no cookie sharing between requests
- `source` drops transparent proxies that leak your real IP (`--keep-transparent` to keep them)
- SOCKS names are always resolved at the proxy (no DNS leak); `--direct-fallback` prints a warning

## Encrypted credential vault

Authenticated proxies should not sit in a plain text list. `.vault` files are
AES-256-GCM encrypted (PBKDF2-SHA256 key derivation), written with mode 0600:

```bash
export BOUNCER_VAULT_PASSPHRASE='...'   # or it prompts
python3 -m bouncer.cli vault init --proxies proxies.txt --out creds.vault
python3 -m bouncer.cli vault add  --file creds.vault --proxies more.txt
python3 -m bouncer.cli vault list --file creds.vault      # masked
python3 -m bouncer.cli serve --proxies creds.vault --port 8899
```

Any command that takes `--proxies` accepts a `.vault` file. A wrong passphrase
is rejected (the tag check fails), never silently ignored.

Measured on the reference host: one `source` run fetched 16,421 lines, parsed
12,306 unique proxies, validated 100 in ~22 s and kept 16 alive across NL, IN,
ID, KH, US, ... - zero money spent. Free public proxies are slow, short-lived
and must never be used for logins or private data.

## Test

```bash
cd bounching-random-proxy-web-borrow
python3 -m unittest discover -s tests -v
```

## Where the exits come from

The pool is only as good as the proxies you put in it. Sources:

- **public proxy lists** (free): `source` harvests them automatically,
- proxies you own or are authorized to use (your servers, VPS fleet, a paid
  proxy service you already have),
- a rotating gateway (Tor, a commercial residential/mobile gateway),
- serverless egress you control (Cloudflare Workers, AWS API Gateway).

This package borrows *your* proxies; it does not discover or take over other
people's machines. Free public proxies are operated by strangers - treat them
as untrusted and never route credentials through them.
