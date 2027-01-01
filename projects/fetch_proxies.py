from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from cse_logger import Logger
from curl_cffi.requests import AsyncSession

PROTOCOLS = ("http", "https", "socks4", "socks5")
RAW_LIMIT = int(os.environ.get("RAW_LIMIT", "50000"))
SAVE_PROVIDER_FILES = os.environ.get("SAVE_PROVIDER_FILES", "0") == "1"


@dataclass(frozen=True, slots=True)
class ProxyEntry:
    protocol: str
    ip: str
    port: int

    def format_line(self, with_protocol: bool) -> str:
        if with_protocol:
            return f"{self.protocol}://{self.ip}:{self.port}"
        return f"{self.ip}:{self.port}"


@dataclass(frozen=True, slots=True)
class SourceSpec:
    protocol: str
    name: str
    url: str
    fmt: str
    filename: str


@dataclass(slots=True)
class SourceResult:
    protocol: str
    name: str
    url: str
    status: int
    ok: bool
    byte_count: int
    valid_count: int
    unique_count: int
    elapsed_sec: float
    saved_file: str | None
    error: str
    proxies: list[ProxyEntry] = field(default_factory=list)

    def to_report_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "name": self.name,
            "url": self.url,
            "status": self.status,
            "ok": self.ok,
            "bytes": self.byte_count,
            "valid_count": self.valid_count,
            "unique_count": self.unique_count,
            "elapsed_sec": self.elapsed_sec,
            "saved_file": self.saved_file,
            "error": self.error,
        }


class IpValidator:
    def __init__(self) -> None:
        self._cache: dict[str, bool] = {}

    def is_valid_public(self, ip_str: str) -> bool:
        cached = self._cache.get(ip_str)
        if cached is not None:
            return cached
        try:
            addr = ipaddress.IPv4Address(ip_str)
            ok = (
                addr.is_global
                and not addr.is_multicast
                and not addr.is_reserved
                and not addr.is_private
                and not addr.is_loopback
                and not addr.is_link_local
                and not addr.is_unspecified
            )
        except ValueError:
            ok = False
        self._cache[ip_str] = ok
        return ok

    @staticmethod
    def sort_key(ip_str: str) -> tuple[int, int, int, int]:
        a, b, c, d = ip_str.split(".")
        return (int(a), int(b), int(c), int(d))


class ProxyParser:
    PROXY_RE = re.compile(
        r"(?:(?P<scheme>https?|socks[45][ah]?)\s*://\s*)?"
        r"(?P<ip>(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?))"
        r"\s*:\s*"
        r"(?P<port>\d{1,5})\b",
        re.IGNORECASE,
    )

    SCHEME_MAP = {
        "http": "http",
        "https": "https",
        "socks4": "socks4",
        "socks4a": "socks4",
        "socks5": "socks5",
        "socks5h": "socks5",
    }

    def __init__(self, validator: IpValidator) -> None:
        self._validator = validator

    def parse(self, text: str, default_proto: str) -> list[ProxyEntry]:
        parsed_json = self._parse_json(text, default_proto)
        if parsed_json is not None:
            return parsed_json
        return self._parse_text(text, default_proto)

    def _parse_text(self, text: str, default_proto: str) -> list[ProxyEntry]:
        out: list[ProxyEntry] = []
        for match in self.PROXY_RE.finditer(text):
            port = int(match.group("port"))
            if not (1 <= port <= 65535):
                continue
            ip = match.group("ip")
            if not self._validator.is_valid_public(ip):
                continue
            raw_scheme = (match.group("scheme") or "").lower()
            proto = self.SCHEME_MAP.get(raw_scheme, default_proto)
            out.append(ProxyEntry(protocol=proto, ip=ip, port=port))
        return out

    def _parse_json(self, text: str, default_proto: str) -> list[ProxyEntry] | None:
        stripped = text.lstrip()
        if not stripped or stripped[0] not in "[{":
            return None
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return None

        items = data if isinstance(data, list) else data.get("data") or data.get("proxies") or []
        if not isinstance(items, list):
            return None

        out: list[ProxyEntry] = []
        for entry in items:
            if isinstance(entry, str):
                match = self.PROXY_RE.search(entry)
                if match:
                    port = int(match.group("port"))
                    ip = match.group("ip")
                    proto = self.SCHEME_MAP.get((match.group("scheme") or "").lower(), default_proto)
                    if 1 <= port <= 65535 and self._validator.is_valid_public(ip):
                        out.append(ProxyEntry(protocol=proto, ip=ip, port=port))
            elif isinstance(entry, dict):
                proxy_field = entry.get("proxy")
                if isinstance(proxy_field, str):
                    match = self.PROXY_RE.search(proxy_field)
                    if match:
                        port = int(match.group("port"))
                        ip = match.group("ip")
                        raw_scheme = (match.group("scheme") or str(entry.get("protocol") or "")).lower()
                        proto = self.SCHEME_MAP.get(raw_scheme, default_proto)
                        if 1 <= port <= 65535 and self._validator.is_valid_public(ip):
                            out.append(ProxyEntry(protocol=proto, ip=ip, port=port))
                            continue

                ip_val = entry.get("ip") or entry.get("host")
                port_val = entry.get("port")
                if not ip_val or port_val is None:
                    continue
                ip = str(ip_val).strip()
                try:
                    port = int(str(port_val).strip())
                except ValueError:
                    continue
                if not (1 <= port <= 65535 and self._validator.is_valid_public(ip)):
                    continue

                protos = entry.get("protocols")
                if isinstance(protos, list) and protos:
                    for pr in protos:
                        proto = self.SCHEME_MAP.get(str(pr).lower(), default_proto)
                        out.append(ProxyEntry(protocol=proto, ip=ip, port=port))
                else:
                    single = str(entry.get("protocol") or entry.get("type") or "").lower()
                    proto = self.SCHEME_MAP.get(single, default_proto)
                    out.append(ProxyEntry(protocol=proto, ip=ip, port=port))
        return out


class HostLimiter:
    def __init__(self, default_per_host: int = 2, cdn_per_host: int = 30) -> None:
        self._default = default_per_host
        self._cdn = cdn_per_host
        self._sems: dict[str, asyncio.Semaphore] = {}

    def semaphore_for(self, url: str) -> asyncio.Semaphore:
        host = (urlparse(url).hostname or "").lower()
        sem = self._sems.get(host)
        if sem is None:
            if host in ("raw.githubusercontent.com", "cdn.jsdelivr.net"):
                limit = self._cdn
            elif host == "www.proxy-list.download":
                limit = 1
            else:
                limit = self._default
            sem = asyncio.Semaphore(limit)
            self._sems[host] = sem
        return sem


class SourceRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.geonode_cfg: dict = {}
        self.groups: dict[str, list[dict]] = {}

    def load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.geonode_cfg = raw.get("geonode_api", {})
        self.groups = raw.get("sources", {})

    @staticmethod
    def sanitize_filename(name: str) -> str:
        return re.sub(r"[^a-z0-9._-]+", "_", name.lower()).strip("_") or "provider"

    def build_specs(self) -> list[SourceSpec]:
        specs: list[SourceSpec] = []
        for proto in sorted(self.groups.keys()):
            entries = self.groups[proto]
            name_counts: dict[str, int] = defaultdict(int)
            for item in entries:
                name_counts[self.sanitize_filename(item["name"])] += 1

            seen_idx: dict[str, int] = defaultdict(int)
            for item in entries:
                base = self.sanitize_filename(item["name"])
                ext = item.get("format", "txt")
                if name_counts[base] == 1:
                    fname = f"{base}.{ext}"
                else:
                    seen_idx[base] += 1
                    fname = f"{base}_{seen_idx[base]}.{ext}"
                specs.append(
                    SourceSpec(
                        protocol=proto,
                        name=item["name"].lower(),
                        url=item["url"],
                        fmt=ext,
                        filename=fname,
                    )
                )
        return specs


class ProxyDownloader:
    def __init__(
        self,
        parser: ProxyParser,
        host_limiter: HostLimiter,
        concurrency: int,
        timeout_sec: float,
        retries: int,
        downloads_dir: Path | None,
    ) -> None:
        self._parser = parser
        self._host_limiter = host_limiter
        self._sem = asyncio.Semaphore(concurrency)
        self._timeout = timeout_sec
        self._retries = retries
        self._downloads_dir = downloads_dir

    async def _fetch_text(self, session: AsyncSession, url: str) -> tuple[int, str, str]:
        last_status = 0
        last_err = ""
        for attempt in range(self._retries + 1):
            try:
                resp = await session.get(url, timeout=self._timeout, allow_redirects=True)
                last_status = resp.status_code
                if resp.status_code == 200:
                    return resp.status_code, resp.text or "", ""
                last_err = f"http {resp.status_code}"
                if resp.status_code not in (408, 429, 500, 502, 503, 504):
                    break
                retry_after = resp.headers.get("Retry-After")
                if retry_after:
                    try:
                        await asyncio.sleep(min(float(retry_after), 15.0))
                        continue
                    except ValueError:
                        pass
            except Exception as exc:
                last_err = f"{type(exc).__name__.lower()}: {str(exc).lower()}"
            if attempt < self._retries:
                base = 2.0 if last_status == 429 else 0.8
                await asyncio.sleep(base * (attempt + 1))
        return last_status, "", last_err

    async def download_one(self, session: AsyncSession, spec: SourceSpec) -> SourceResult:
        host_sem = self._host_limiter.semaphore_for(spec.url)
        host = (urlparse(spec.url).hostname or "").lower()
        async with self._sem:
            async with host_sem:
                if host == "www.proxy-list.download":
                    await asyncio.sleep(1.2)
                t0 = time.monotonic()
                status, body, err = await self._fetch_text(session, spec.url)
                elapsed = round(time.monotonic() - t0, 2)

                if status != 200 or not body:
                    return SourceResult(
                        protocol=spec.protocol,
                        name=spec.name,
                        url=spec.url,
                        status=status,
                        ok=False,
                        byte_count=0,
                        valid_count=0,
                        unique_count=0,
                        elapsed_sec=elapsed,
                        saved_file=None,
                        error=err or "empty response",
                    )

                saved_path: Path | None = None
                if self._downloads_dir is not None:
                    proto_dir = self._downloads_dir / spec.protocol
                    proto_dir.mkdir(parents=True, exist_ok=True)
                    saved_path = proto_dir / spec.filename
                    saved_path.write_text(body, encoding="utf-8")

                parsed = self._parser.parse(body, default_proto=spec.protocol)
                unique_cnt = len(set(parsed))
                return SourceResult(
                    protocol=spec.protocol,
                    name=spec.name,
                    url=spec.url,
                    status=status,
                    ok=unique_cnt > 0,
                    byte_count=len(body.encode("utf-8", errors="ignore")),
                    valid_count=len(parsed),
                    unique_count=unique_cnt,
                    elapsed_sec=elapsed,
                    saved_file=str(saved_path) if saved_path else None,
                    error="" if unique_cnt > 0 else "no valid proxies parsed",
                    proxies=parsed,
                )


class GeoNodePaginator:
    def __init__(self, downloader: ProxyDownloader, cfg: dict) -> None:
        self._downloader = downloader
        self._cfg = cfg

    async def fetch_all(self, session: AsyncSession) -> list[SourceResult]:
        if not self._cfg or not self._cfg.get("enabled", False):
            return []

        base_url = self._cfg["base_url"]
        limit = int(self._cfg.get("limit", 500))
        max_pages = int(self._cfg.get("max_pages", 25))

        first_spec = SourceSpec(
            protocol="mixed",
            name="geonode-page-01",
            url=f"{base_url}?limit={limit}&page=1&sort_by=lastChecked&sort_type=desc",
            fmt="json",
            filename="geonode_page_01.json",
        )
        first_res = await self._downloader.download_one(session, first_spec)
        results = [first_res]
        if not first_res.ok or not first_res.saved_file:
            return results

        try:
            total = int(json.loads(Path(first_res.saved_file).read_text(encoding="utf-8")).get("total", 0))
        except Exception:
            total = 0

        if total <= limit:
            return results

        total_pages = min(max_pages, (total + limit - 1) // limit)
        tasks = [
            self._downloader.download_one(
                session,
                SourceSpec(
                    protocol="mixed",
                    name=f"geonode-page-{page:02d}",
                    url=f"{base_url}?limit={limit}&page={page}&sort_by=lastChecked&sort_type=desc",
                    fmt="json",
                    filename=f"geonode_page_{page:02d}.json",
                ),
            )
            for page in range(2, total_pages + 1)
        ]
        results.extend(await asyncio.gather(*tasks))
        return results


class RawWriter:
    """writes the merged raw pool, split per protocol."""

    def __init__(self, validator: IpValidator, raw_dir: Path, limit: int) -> None:
        self._validator = validator
        self._raw_dir = raw_dir
        self._limit = limit

    def _sorted(self, entries: set[tuple[str, int]]) -> list[tuple[str, int]]:
        return sorted(entries, key=lambda x: (self._validator.sort_key(x[0]), x[1]))

    def write(self, results: list[SourceResult]) -> dict:
        raw_total = 0
        by_proto_sets: dict[str, set[tuple[str, int]]] = defaultdict(set)
        union: set[tuple[str, int]] = set()

        for res in results:
            if not res.ok:
                continue
            raw_total += len(res.proxies)
            for entry in res.proxies:
                proto = entry.protocol if entry.protocol in PROTOCOLS else res.protocol
                if proto not in PROTOCOLS:
                    continue
                by_proto_sets[proto].add((entry.ip, entry.port))
                union.add((entry.ip, entry.port))

        self._raw_dir.mkdir(parents=True, exist_ok=True)
        stats: dict[str, int] = {}
        published_union: set[tuple[str, int]] = set()

        for proto in PROTOCOLS:
            entries = self._sorted(by_proto_sets.get(proto, set()))
            kept = entries[: self._limit]
            lines = [f"{ip}:{port}" for ip, port in kept]
            (self._raw_dir / f"{proto}.txt").write_text(
                "\n".join(lines) + ("\n" if lines else ""), encoding="utf-8"
            )
            stats[proto] = len(entries)
            stats[f"{proto}_published"] = len(kept)
            published_union.update(kept)

        union_entries = self._sorted(published_union)
        union_lines = [f"{ip}:{port}" for ip, port in union_entries]
        (self._raw_dir / "all.txt").write_text(
            "\n".join(union_lines) + ("\n" if union_lines else ""), encoding="utf-8"
        )
        stats["all"] = len(union_entries)

        return {
            "raw_total": raw_total,
            "unique_total": len(union_entries),
            "dupes_removed": raw_total - len(union_entries),
            "by_protocol": {p: stats[p] for p in PROTOCOLS},
            "published": {p: stats[f"{p}_published"] for p in PROTOCOLS},
            "limit": self._limit,
        }


class FreeProxyApp:
    def __init__(self) -> None:
        self.log = Logger(name="ryze")

    async def run(self) -> int:
        self.log.sys("free proxy fetcher - made by ryze")

        project_dir = Path(__file__).resolve().parent
        repo_root = project_dir.parent

        raw_dir = repo_root / "proxies" / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)

        sources_file = project_dir / "sources" / "sources.json"
        if not sources_file.exists():
            self.log.error(f"missing {sources_file}")
            return 1

        registry = SourceRegistry(sources_file)
        registry.load()
        specs = registry.build_specs()

        include_geonode = registry.geonode_cfg.get("enabled", False)

        self.log.info(
            f"pulling {len(specs)} sources"
            + (" + geonode api" if include_geonode else "")
            + " with curl_cffi chrome"
        )

        validator = IpValidator()
        parser = ProxyParser(validator)
        limiter = HostLimiter(default_per_host=2, cdn_per_host=30)
        provider_dir = (raw_dir / "providers") if SAVE_PROVIDER_FILES else None
        downloader = ProxyDownloader(
            parser=parser,
            host_limiter=limiter,
            concurrency=30,
            timeout_sec=25.0,
            retries=2,
            downloads_dir=provider_dir,
        )
        paginator = GeoNodePaginator(downloader, registry.geonode_cfg)
        writer = RawWriter(validator, raw_dir, RAW_LIMIT)

        t0 = time.monotonic()
        async with AsyncSession(impersonate="chrome") as session:
            tasks = [downloader.download_one(session, s) for s in specs]
            if include_geonode:
                raw_results, geo_results = await asyncio.gather(
                    asyncio.gather(*tasks),
                    paginator.fetch_all(session),
                )
                results = list(raw_results) + list(geo_results)
            else:
                results = list(await asyncio.gather(*tasks))

        stats = writer.write(results)

        elapsed = round(time.monotonic() - t0, 2)
        succeeded = sum(1 for r in results if r.ok)
        failed = [r for r in results if not r.ok]

        report = {
            "author": "made by ryze",
            "elapsed_sec": elapsed,
            "providers_total": len(results),
            "providers_succeeded": succeeded,
            "providers_failed": len(failed),
            "stats": stats,
            "sources": [r.to_report_dict() for r in sorted(results, key=lambda x: (-x.unique_count, x.name))],
        }
        (raw_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        self.log.success(f"providers ok: {succeeded}/{len(results)} in {elapsed}s")
        self.log.info(f"raw valid: {stats['raw_total']:,} | dupes dropped: {stats['dupes_removed']:,}")
        self.log.success(f"unique pool: {stats['unique_total']:,} -> {raw_dir}/all.txt")
        proto_str = ", ".join(f"{k}={v:,}" for k, v in stats["by_protocol"].items())
        self.log.info(f"pool breakdown: {proto_str}")

        for f in failed:
            self.log.warn(f"skipped {f.protocol}/{f.name} ({f.error})")

        return 0 if stats["unique_total"] > 0 else 2


if __name__ == "__main__":
    raise SystemExit(asyncio.run(FreeProxyApp().run()))
