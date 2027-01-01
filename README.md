# free-proxy-list

> free proxies, checked on a loop. every 5 minutes. made by ryze.

<p align="left">
  <a href="https://discord.com/users/1420036436505268244">
    <img src="https://lanyard.cnrad.dev/api/1420036436505268244?theme=dark&bg=0d1117&borderRadius=10px&animated=true&idleMessage=chilling" alt="discord presence" />
  </a>
</p>

---

## the idea

pull a couple hundred proxy lists off the internet, throw them at a checker, publish
whatever actually works. then do it again in five minutes.

```text
projects/sources/sources.json  ──▶  projects/fetch_proxies.py
                                            │
                                            ▼
                                      proxies/raw/      (found, unverified)
                                            │
                                            ▼
                                     projects/checker
                                            │
                                            ▼
                                   proxies/checked/    (verified alive)
```

## what's in here

```text
free-proxy-list/
├── proxies/
│   ├── raw/                       found, not verified
│   │   ├── http.txt               ip:port
│   │   ├── https.txt              ip:port
│   │   ├── socks4.txt             ip:port
│   │   ├── socks5.txt             ip:port
│   │   ├── all.txt                union of the four
│   │   └── report.json            per-source stats from the last fetch
│   └── checked/                   verified alive right now
│       ├── http.txt               ip:port
│       ├── socks4.txt             ip:port
│       ├── socks5.txt             ip:port
│       ├── all.txt                union of the three
│       └── detailed.txt           protocol://ip:port <tab> latency_ms
├── projects/
│   ├── fetch_proxies.py           the fetcher
│   ├── checker/                   the checker (rust)
│   ├── requirements.txt
│   └── sources/
│       └── sources.json           208 sources + geonode api
└── .github/workflows/
    └── update.yml                 the 5 minute loop
```

## grabbing proxies

```bash
# all of them
curl -s https://raw.githubusercontent.com/snipe1337/free-proxy-list/main/proxies/checked/all.txt

# just the http ones
curl -s https://raw.githubusercontent.com/snipe1337/free-proxy-list/main/proxies/checked/http.txt

# with latency, sorted by how fast they are
curl -s https://raw.githubusercontent.com/snipe1337/free-proxy-list/main/proxies/checked/detailed.txt
```

using one:

```bash
curl -x http://1.2.3.4:8080 http://api.ipify.org/
curl --proxy socks5h://1.2.3.4:1080 http://api.ipify.org/
```

```python
import requests

proxy = "http://1.2.3.4:8080"
r = requests.get("http://api.ipify.org/", proxies={"http": proxy}, timeout=10)
print(r.text)
```

## how it works

**fetcher** — `projects/fetch_proxies.py`

- hits **208 static/api sources** + paginated **geonode api** (219 endpoints) listed in `projects/sources/sources.json`
- `curl_cffi` with chrome tls impersonation, per-host rate limiting, `retry-after` handling
- parses plain `ip:port`, `protocol://ip:port`, tagged lines, and json schemas
- drops private / loopback / link-local / multicast / reserved ipv4
- writes `proxies/raw/<protocol>.txt` sorted, `proxies/raw/all.txt` as the union, `proxies/raw/report.json` for the stats

**checker** — `projects/checker/`

- async rust, tokio, `4096` workers, `opt-level = 3`, `lto = true`
- `2200ms` tcp connect timeout, `4000ms` i/o timeout
- probes each host end to end against `http://api.ipify.org/` over http, socks5, and socks4
- reuses the first tcp stream, pre-builds the request bytes, flushes results every `2s`
- finds `proxies/` by walking up from wherever it is run, so it works from any directory

**loop** — `.github/workflows/update.yml`

- cron `*/5 * * * *`, builds the checker, fetches, checks, commits `proxies/`
- `concurrency` group with `cancel-in-progress` so runs never pile up
- every run leaves a commit behind, so the history is a running log of what the
  lists looked like. each commit message carries the alive count and a diffstat
  of the proxy files it touched

## notes

- `proxies/raw/` holds the first `130000` unique entries per protocol out of a much bigger pool.
  the real totals live in `proxies/raw/report.json`.
- `proxies/checked/http.txt` covers both the http and https source lists. an https proxy is an
  http proxy that also speaks `connect`, and that's what gets probed.
- these are random public nodes. don't send anything you care about through them.
- `proxies/` is rewritten by a machine. don't hand-edit it.

made by **ryze**.
