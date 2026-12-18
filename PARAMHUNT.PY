#!/usr/bin/env python3
"""
paramhunt v2.0 — Arjun-level hidden parameter discovery
────────────────────────────────────────────────────────
Multi-signal, dynamic-baseline-aware parameter discovery with
full JS bundle crawling and endpoint extraction.

Signals: reflection, status change, Location/Content-Type change,
structural body hash, adaptive length delta, time delta, differential
between two unique probes.

For authorized bug bounties, CTFs, and internal audits only.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import secrets
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Optional
from urllib.parse import urljoin, urlparse, urlencode, parse_qsl, urlunparse

import httpx

try:
    from rich.console import Console
    from rich.table import Table
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None


VERSION = "2.0"

BANNER = r"""
  ██████╗  █████╗ ██████╗  █████╗ ███╗   ███╗██╗  ██╗██╗   ██╗███╗   ██╗████████╗
  ██╔══██╗██╔══██╗██╔══██╗██╔══██╗████╗ ████║██║  ██║██║   ██║████╗  ██║╚══██╔══╝
  ██████╔╝███████║██████╔╝███████║██╔████╔██║███████║██║   ██║██╔██╗ ██║   ██║
  ██╔═══╝ ██╔══██║██╔══██╗██╔══██║██║╚██╔╝██║██╔══██║██║   ██║██║╚██╗██║   ██║
  ██║     ██║  ██║██║  ██║██║  ██║██║ ╚═╝ ██║██║  ██║╚██████╔╝██║ ╚████║   ██║
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝
"""

DESCRIPTION = f"""
  CYTRIX  //  PARAMHUNT  v{VERSION}
  ─────────────────────────────────────────────────────────────
  Arjun-level hidden parameter discovery.

  · 7-signal detection: reflection, status, Location, Content-Type,
    structural hash, adaptive length, time delta
  · N-sample baseline with variance analysis (dynamic-page aware)
  · Differential testing (2 unique probes → proves value matters)
  · Full JS bundle crawling (up to 2 MB per file, follows imports)
  · query / form / JSON body testing
  · Weighted confidence with per-signal breakdown

  For authorized bug bounties, CTFs, and internal audits only.
"""


# ── Wordlist ─────────────────────────────────────────────────────────────────
BUILTIN_PARAMS = [
    "id","user","username","email","name","q","query","search","page","limit",
    "offset","sort","order","filter","type","format","callback","url","redirect",
    "next","return","returnUrl","goto","dest","destination","file","path","dir",
    "filepath","load","read","download","src","img","image","template","include",
    "lang","language","locale","debug","test","admin","token","key","api_key",
    "apikey","access_token","auth","session","sid","action","cmd","exec","run",
    "do","method","mode","view","op","operation","data","value","val","input",
    "output","content","text","message","msg","title","desc","description",
    "comment","code","state","status","flag","enable","disable","start","end",
    "from","to","since","until","date","time","year","month","day","category",
    "cat","tag","tagid","group","uid","userid","account","acct","orderby",
    "groupby","table","column","field","select","where","sql","sortby",
    "direction","asc","desc","page_size","per_page","pagesize","perpage","count",
    "cursor","after","before","last","first","prev","since_id","max_id","min_id",
]

HTML_PATTERNS = [
    r'href=["\']([^"\']+)["\']',
    r'src=["\']([^"\']+)["\']',
    r'action=["\']([^"\']+)["\']',
]

JS_PATTERNS = [
    r'fetch\(\s*["\']([^"\']+)["\']',
    r'axios\.(?:get|post|put|delete|patch)\(\s*["\']([^"\']+)["\']',
    r'\.open\(\s*["\'][A-Z]+["\']\s*,\s*["\']([^"\']+)["\']',
    r'["\'](/api/[a-zA-Z0-9_\-/]+)["\']',
    r'["\'](/v[0-9]+/[a-zA-Z0-9_\-/]+)["\']',
    r'["\'](/[a-zA-Z0-9_\-/]+\.(?:json|xml|php|asp|aspx|jsp))["\']',
    r'["\'](/[a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-/]+)["\']',
]

SKIP_EXTENSIONS = (
    ".css",".png",".jpg",".jpeg",".gif",".ico",".svg",".woff",".woff2",
    ".ttf",".eot",".mp4",".webm",".pdf",".zip",".tar",".gz",".map",
)

BODY_CAP = 2_000_000   # bytes analyzed per response (crawling)
SNIPPET_CAP = 4_000    # bytes stored for reflection checks


# ── Data model ───────────────────────────────────────────────────────────────
@dataclass
class Sample:
    status: int
    length: int
    headers: dict
    elapsed: float
    structural_hash: str
    body_snippet: str
    _full_body: str = ""


@dataclass
class Baseline:
    samples: list[Sample] = field(default_factory=list)

    def status_set(self) -> set[int]:
        return {s.status for s in self.samples}

    def length_mean(self) -> float:
        return sum(s.length for s in self.samples) / max(len(self.samples), 1)

    def length_std(self) -> float:
        if len(self.samples) < 2:
            return 0.0
        m = self.length_mean()
        return (sum((s.length - m) ** 2 for s in self.samples) / len(self.samples)) ** 0.5

    def length_threshold(self) -> float:
        mean = self.length_mean()
        std = self.length_std()
        return max(mean * 0.05, std * 2.5, 20.0)

    def is_stable(self) -> bool:
        if len(self.samples) < 2:
            return True
        if len({s.structural_hash for s in self.samples}) > 1:
            return False
        if len({s.status for s in self.samples}) > 1:
            return False
        mean = self.length_mean()
        std = self.length_std()
        if mean > 0 and (std / mean) > 0.10:
            return False
        return True

    def median_elapsed(self) -> float:
        els = sorted(s.elapsed for s in self.samples)
        return els[len(els) // 2] if els else 0.0

    def max_elapsed(self) -> float:
        return max((s.elapsed for s in self.samples), default=0.0)

    def headers_signature(self) -> dict:
        keys = ("location","content-type","www-authenticate","content-length",
                "x-frame-options","access-control-allow-origin")
        return {k: {s.headers.get(k,"") for s in self.samples} for k in keys}


@dataclass
class Signal:
    name: str
    fired: bool
    weight: float
    detail: str


@dataclass
class Hit:
    endpoint: str
    param: str
    location: str
    confidence: str
    score: float
    signals: list
    reason: str


# ── Helpers ──────────────────────────────────────────────────────────────────
def print_banner() -> None:
    if RICH and console:
        console.print(f"[bold red]{BANNER}[/bold red]")
        console.print(DESCRIPTION, style="cyan")
    else:
        print(BANNER); print(DESCRIPTION)


def normalize_url(url: str) -> str:
    if not url.startswith(("http://","https://")):
        url = "https://" + url
    return url.rstrip("/")


def add_query_param(url: str, param: str, value: str) -> str:
    p = urlparse(url)
    qs = dict(parse_qsl(p.query, keep_blank_values=True))
    qs[param] = value
    return urlunparse(p._replace(query=urlencode(qs)))


def structural_hash(body: str) -> str:
    b = body[:BODY_CAP]
    b = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
               "UUID", b, flags=re.I)
    b = re.sub(r"\b[a-f0-9]{16,}\b", "HEX", b, flags=re.I)
    b = re.sub(r"\b\d{8,}\b", "NUM", b)
    b = re.sub(r"\s+", " ", b)
    return hashlib.md5(b.encode("utf-8", "replace")).hexdigest()


def make_sample(r: httpx.Response, elapsed: float) -> Sample:
    body = r.text if r.text else ""
    return Sample(
        status=r.status_code,
        length=len(body),
        headers={k.lower(): v for k, v in r.headers.items()},
        elapsed=elapsed,
        structural_hash=structural_hash(body),
        body_snippet=body[:SNIPPET_CAP],
        _full_body=body[:BODY_CAP],
    )


async def safe_request(client: httpx.AsyncClient, method: str, url: str,
                       timeout: float, **kwargs) -> tuple[Optional[Sample], Optional[str]]:
    for attempt in range(2):
        try:
            start = time.monotonic()
            if method == "GET":
                r = await client.get(url, timeout=timeout,
                                     follow_redirects=False, **kwargs)
            else:
                r = await client.request(method, url, timeout=timeout,
                                         follow_redirects=False, **kwargs)
            elapsed = time.monotonic() - start
            if r.status_code == 429 and attempt == 0:
                await asyncio.sleep(2.0)
                continue
            return make_sample(r, elapsed), None
        except httpx.TimeoutException:
            return None, "timeout"
        except Exception as e:
            return None, str(e)[:80]
    return None, "rate_limited"


# ── Endpoint discovery ───────────────────────────────────────────────────────
def extract_from_text(text: str, base: str, patterns: list[str]) -> set[str]:
    out: set[str] = set()
    for pat in patterns:
        for m in re.finditer(pat, text, re.I):
            raw = m.group(1)
            if raw.startswith(("javascript:","mailto:","tel:","#","data:")):
                continue
            out.add(urljoin(base, raw))
    return out


def extract_js_urls(text: str, base: str) -> set[str]:
    out: set[str] = set()
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', text, re.I):
        out.add(urljoin(base, m.group(1)))
    return out


async def discover_endpoints(target: str, client: httpx.AsyncClient,
                             timeout: float, depth: int) -> list[str]:
    """Crawl target + JS bundles; print every endpoint with source tag."""
    endpoints: set[str] = set()
    endpoint_src: dict[str, str] = {}
    visited: set[str] = set()
    queue: list[tuple[str, str]] = [(target, "html")]
    js_crawled = 0
    html_crawled = 0
    target_host = urlparse(target).netloc

    for level in range(depth + 1):
        if not queue:
            break
        next_queue: list[tuple[str, str]] = []

        for url, kind in queue:
            if url in visited:
                continue
            visited.add(url)

            r, err = await safe_request(client, "GET", url, timeout)
            if not r:
                print(f"    [skip] {url}  ({err or 'no response'})")
                continue

            body = r._full_body or r.body_snippet
            ctype = r.headers.get("content-type", "").lower()
            is_js = (url.endswith(".js") or "javascript" in ctype
                     or "ecmascript" in ctype)

            if is_js:
                js_crawled += 1
                print(f"  [JS]  {url}  ({r.length:,} bytes, level {level})")
            else:
                html_crawled += 1

            found_here: set[str] = set()
            if is_js:
                found_here |= extract_from_text(body, target, JS_PATTERNS)
                for m in re.finditer(
                    r'''(?:import|require)\s*\(?[\'"]([^\'"]+)[\'"]''',
                    body, re.I):
                    found_here.add(urljoin(url, m.group(1)))
            else:
                found_here |= extract_from_text(body, url, HTML_PATTERNS)
                found_here |= extract_from_text(body, target, JS_PATTERNS)

            for ep in found_here:
                if urlparse(ep).netloc != target_host:
                    continue
                if not is_js and ep.endswith(SKIP_EXTENSIONS):
                    continue
                if ep not in endpoints:
                    endpoints.add(ep)
                    endpoint_src[ep] = "js" if is_js else "html"
                    print(f"    → {ep}   [from {'JS' if is_js else 'HTML'}]")

            if level < depth:
                for js in extract_js_urls(body, url):
                    if js not in visited and js.endswith(".js"):
                        next_queue.append((js, "js"))
                if is_js:
                    for m in re.finditer(
                        r'''(?:import|require)\s*\(?[\'"]([^\'"]+\.js)[\'"]''',
                        body, re.I):
                        imp = urljoin(url, m.group(1))
                        if imp not in visited:
                            next_queue.append((imp, "js"))

        queue = next_queue

    print(f"\n[+] Crawl stats: {html_crawled} HTML, {js_crawled} JS file(s)")
    print(f"[+] Unique endpoints: {len(endpoints)} "
          f"({sum(1 for s in endpoint_src.values() if s=='js')} from JS, "
          f"{sum(1 for s in endpoint_src.values() if s=='html')} from HTML)")
    return sorted(endpoints)


# ── Baseline capture ─────────────────────────────────────────────────────────
async def capture_baseline(client: httpx.AsyncClient, endpoint: str,
                           location: str, samples_n: int,
                           timeout: float) -> Optional[Baseline]:
    bl = Baseline()
    for _ in range(samples_n):
        if location == "query":
            s, _ = await safe_request(client, "GET", endpoint, timeout)
        elif location == "form":
            s, _ = await safe_request(client, "POST", endpoint, timeout, data={})
        elif location == "json":
            s, _ = await safe_request(client, "POST", endpoint, timeout, json={})
        else:
            return None
        if s is None:
            return None
        bl.samples.append(s)
        await asyncio.sleep(0.05)
    return bl


# ── Signal analysis ──────────────────────────────────────────────────────────
def analyze_probe(probe: Sample, bl: Baseline, token: str,
                  location: str) -> list[Signal]:
    signals: list[Signal] = []
    stable = bl.is_stable()

    reflected_body = token in probe.body_snippet
    reflected_hdr = any(token in v for v in probe.headers.values())
    if reflected_body or reflected_hdr:
        where = "body" if reflected_body else "header"
        weight = 4.0 if reflected_body else 3.0
        signals.append(Signal("reflection", True, weight,
                              f"token reflected in {where}"))
    else:
        signals.append(Signal("reflection", False, 0.0, "not reflected"))

    if probe.status not in bl.status_set():
        signals.append(Signal("status_change", True, 3.0,
                              f"{list(bl.status_set())} → {probe.status}"))
    else:
        signals.append(Signal("status_change", False, 0.0, "same status"))

    loc_before = bl.headers_signature().get("location", {""})
    loc_after = probe.headers.get("location", "")
    if stable and loc_after not in loc_before and loc_after:
        signals.append(Signal("location_header", True, 3.0,
                              f"Location: {loc_after[:60]}"))

    ct_before = bl.headers_signature().get("content-type", {""})
    ct_after = probe.headers.get("content-type", "")
    if stable and ct_after and ct_after not in ct_before:
        signals.append(Signal("content_type", True, 2.0, f"{ct_after[:60]}"))

    if stable:
        baseline_hashes = {s.structural_hash for s in bl.samples}
        if probe.structural_hash not in baseline_hashes:
            signals.append(Signal("structure_change", True, 2.0,
                                  "body structure differs from baseline"))

    if stable:
        delta = abs(probe.length - bl.length_mean())
        if delta > bl.length_threshold():
            signals.append(Signal("length_delta", True, 2.0,
                                  f"{int(bl.length_mean())}→{probe.length} "
                                  f"(+{int(delta)})"))

    if probe.elapsed > bl.max_elapsed() * 2 and probe.elapsed > bl.median_elapsed() + 1.0:
        signals.append(Signal("time_delay", True, 2.0,
                              f"{probe.elapsed:.2f}s vs baseline "
                              f"{bl.median_elapsed():.2f}s"))

    return signals


def analyze_differential(p1: Sample, p2: Sample, token1: str,
                         token2: str) -> list[Signal]:
    signals: list[Signal] = []
    if p1.status != p2.status:
        signals.append(Signal("differential_status", True, 3.0,
                              f"{p1.status} vs {p2.status}"))
        return signals

    if token1 in p1.body_snippet and token2 in p2.body_snippet:
        signals.append(Signal("differential_reflection", True, 4.0,
                              "both tokens reflected"))
        return signals

    if p1.structural_hash != p2.structural_hash:
        if abs(p1.length - p2.length) > 10:
            signals.append(Signal("differential_structure", True, 2.5,
                                  f"len {p1.length} vs {p2.length}"))
        else:
            signals.append(Signal("differential_structure", True, 1.5,
                                  "structure differs between probes"))
    return signals


# ── Param tester ─────────────────────────────────────────────────────────────
async def test_param(client: httpx.AsyncClient, endpoint: str, param: str,
                     bl: Baseline, location: str, timeout: float,
                     quick: bool = False) -> Optional[Hit]:
    tok1 = f"pht_{secrets.token_hex(6)}"
    tok2 = f"pht_{secrets.token_hex(6)}"

    async def probe(val: str) -> Optional[Sample]:
        if location == "query":
            url = add_query_param(endpoint, param, val)
            s, _ = await safe_request(client, "GET", url, timeout)
        elif location == "form":
            s, _ = await safe_request(client, "POST", endpoint, timeout,
                                      data={param: val})
        elif location == "json":
            s, _ = await safe_request(client, "POST", endpoint, timeout,
                                      json={param: val})
        else:
            return None
        return s

    p1 = await probe(tok1)
    if p1 is None:
        return None

    signals = analyze_probe(p1, bl, tok1, location)

    if not quick:
        p2 = await probe(tok2)
        if p2 is not None:
            signals.extend(analyze_differential(p1, p2, tok1, tok2))

    score = sum(s.weight for s in signals if s.fired)
    if score <= 0:
        return None

    if score >= 5.0:
        conf = "high"
    elif score >= 2.5:
        conf = "medium"
    else:
        conf = "low"

    fired = [s for s in signals if s.fired]
    reason = "; ".join(f"{s.name}(+{s.weight:.0f})" for s in fired)

    return Hit(endpoint=endpoint, param=param, location=location,
               confidence=conf, score=score,
               signals=[asdict(s) for s in signals], reason=reason)


# ── Main orchestration ───────────────────────────────────────────────────────
async def process_endpoint(client: httpx.AsyncClient, endpoint: str,
                           params: list[str], args,
                           sem: asyncio.Semaphore) -> list[Hit]:
    all_hits: list[Hit] = []
    for location in args.body_types:
        bl = await capture_baseline(client, endpoint, location,
                                    args.samples, args.timeout)
        if bl is None or len(bl.samples) == 0:
            continue
        if not bl.is_stable() and args.verbose:
            print(f"    [!] {endpoint} [{location}] dynamic baseline "
                  f"(std={bl.length_std():.0f})")

        async def run(param: str) -> Optional[Hit]:
            async with sem:
                return await test_param(client, endpoint, param, bl,
                                        location, args.timeout, quick=args.quick)

        tasks = [run(p) for p in params]
        for coro in asyncio.as_completed(tasks):
            hit = await coro
            if hit:
                all_hits.append(hit)
    return all_hits


async def run(args) -> int:
    target = normalize_url(args.target)
    headers = {"User-Agent": args.user_agent or f"paramhunt/{VERSION} (authorized)"}
    if args.cookie:
        headers["Cookie"] = args.cookie
    for h in (args.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    if args.params:
        params = [p.strip() for p in args.params.split(",") if p.strip()]
    elif args.wordlist:
        with open(args.wordlist, encoding="utf-8") as fh:
            params = [ln.strip() for ln in fh
                      if ln.strip() and not ln.startswith("#")]
    else:
        params = BUILTIN_PARAMS.copy()
    if args.max_params and len(params) > args.max_params:
        params = params[:args.max_params]

    if args.body_types == "all":
        locations = ["query", "form", "json"]
    elif args.body_types == "query":
        locations = ["query"]
    else:
        locations = [t.strip() for t in args.body_types.split(",") if t.strip()]
    args.body_types = locations

    timeout = httpx.Timeout(args.timeout)
    limits = httpx.Limits(max_connections=args.concurrency * 2,
                          max_keepalive_connections=args.concurrency)
    sem = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(verify=False, headers=headers,
                                 timeout=timeout, limits=limits) as client:
        if args.endpoints:
            endpoints = [normalize_url(e) for e in args.endpoints.split(",")]
            print(f"[*] Using {len(endpoints)} explicit endpoint(s):")
            for ep in endpoints:
                print(f"    • {ep}")
        else:
            print(f"[*] Discovering endpoints on {target} (depth {args.depth})...")
            print(f"[*] Crawling JS bundles to depth {args.depth}\n")
            endpoints = await discover_endpoints(target, client,
                                                 args.timeout, args.depth)

        if args.max_endpoints and len(endpoints) > args.max_endpoints:
            endpoints = endpoints[:args.max_endpoints]
            print(f"[*] Capped to {args.max_endpoints} endpoint(s)")

        if not endpoints:
            print("[!] No endpoints discovered. Try --depth 2 or --endpoints.")
            return 2

        print(f"\n[*] Endpoint list ({len(endpoints)}):")
        for ep in endpoints[:30]:
            print(f"    {ep}")
        if len(endpoints) > 30:
            print(f"    ... (+{len(endpoints)-30} more)")

        print(f"\n[*] Testing {len(params)} params × {len(endpoints)} endpoints "
              f"× {len(locations)} location(s)")
        print(f"[*] Baseline samples: {args.samples} | "
              f"Quick: {args.quick} | Concurrency: {args.concurrency}\n")

        all_hits: list[Hit] = []
        t0 = time.monotonic()
        for i, ep in enumerate(endpoints, 1):
            print(f"[{i}/{len(endpoints)}] {ep}")
            hits = await process_endpoint(client, ep, params, args, sem)
            all_hits.extend(hits)
            for h in hits:
                if h.confidence != "low" or args.show_low:
                    print(f"    [+] ?{h.param} ({h.location}) "
                          f"[{h.confidence.upper()}] {h.reason}")
        elapsed = time.monotonic() - t0
        print(f"\n[*] Done in {elapsed:.1f}s")

        report_hits = [h for h in all_hits
                       if h.confidence != "low" or args.show_low]

        print("\n" + "=" * 70)
        print(f" RESULTS — {len(report_hits)} hit(s)")
        print("=" * 70)
        if RICH and console and report_hits:
            table = Table(show_lines=False)
            table.add_column("Endpoint", style="cyan", overflow="fold")
            table.add_column("Param", style="green")
            table.add_column("Loc", style="blue")
            table.add_column("Conf", style="yellow")
            table.add_column("Score", style="magenta")
            table.add_column("Signals", style="dim", overflow="fold")
            for h in sorted(report_hits, key=lambda x: -x.score):
                table.add_row(h.endpoint, h.param, h.location,
                              h.confidence, f"{h.score:.1f}", h.reason)
            console.print(table)
        else:
            for h in sorted(report_hits, key=lambda x: -x.score):
                print(f"  {h.endpoint}")
                print(f"    ?{h.param} ({h.location}) "
                      f"[{h.confidence}] score={h.score:.1f}")
                print(f"    signals: {h.reason}\n")

        if args.json:
            payload = {
                "target": target,
                "version": VERSION,
                "endpoints_tested": len(endpoints),
                "params_tested": len(params),
                "locations": locations,
                "elapsed_seconds": round(elapsed, 1),
                "hits": [asdict(h) for h in report_hits],
                "urls_query": [
                    add_query_param(h.endpoint, h.param, "1")
                    for h in report_hits if h.location == "query"
                ],
                "urls_post": [
                    {"url": h.endpoint, "param": h.param, "location": h.location}
                    for h in report_hits if h.location in ("form","json")
                ],
            }
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            print(f"\n[+] Results saved to {args.json}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="paramhunt v2.0 — Arjun-level parameter discovery "
                    "(authorized testing only).")
    ap.add_argument("target", help="Target URL")
    ap.add_argument("--depth", type=int, default=1, help="JS crawl depth")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--samples", type=int, default=3,
                    help="Baseline samples per endpoint (default 3)")
    ap.add_argument("--body-types", default="query",
                    help="'query', 'form', 'json', 'all', or comma-list")
    ap.add_argument("--wordlist", help="Custom param wordlist")
    ap.add_argument("--params", help="Comma-separated params to test")
    ap.add_argument("--endpoints", help="Comma-separated endpoints (skip discovery)")
    ap.add_argument("--max-endpoints", type=int, default=50)
    ap.add_argument("--max-params", type=int, default=0)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--show-low", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--cookie")
    ap.add_argument("--header", action="append")
    ap.add_argument("--user-agent")
    ap.add_argument("--json")
    ap.add_argument("--no-banner", action="store_true")
    args = ap.parse_args()
    if not args.no_banner:
        print_banner()
    try:
        return asyncio.run(run(args))
    except KeyboardInterrupt:
        print("\n[!] Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())