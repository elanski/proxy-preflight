#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TCP reachability prefilter for configs xray cannot E2E-check.

Reads a links file (file:// entries or plain subscription URLs), extracts every
supported proxy URI, opens a TCP connection to host:port and writes the ones
that answered. This is reachability only, NOT an E2E proof: a TCP-open port may
still be a dead/foreign service.

Outputs a header + one key per line, deduplicated by normalized key.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import os
import socket
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    from lib.parsing import parse_proxy_url
except Exception:
    parse_proxy_url = None

URI_PREFIXES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")


def _read_source(path: str) -> str:
    if path.startswith("file://"):
        with open(path[7:], encoding="utf-8", errors="replace") as f:
            return f.read()
    import urllib.request
    req = urllib.request.Request(path, headers={"User-Agent": "proxy-preflight/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", errors="replace")


def _load_keys(links_file: str) -> list[str]:
    keys, seen = [], set()
    with open(links_file, encoding="utf-8", errors="replace") as f:
        sources = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    for src in sources:
        try:
            text = _read_source(src)
        except Exception as e:
            print(f"WARN {src[:80]}: {e}", file=sys.stderr)
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith(URI_PREFIXES):
                continue
            key = line.split("#", 1)[0].strip()
            if key and key not in seen:
                seen.add(key)
                keys.append(key)
    return keys


def _check(key: str) -> tuple[str, bool, str]:
    if not parse_proxy_url:
        return key, False, "no parser"
    p = parse_proxy_url(key)
    if not p:
        return key, False, "parse"
    host, port = p.get("address"), p.get("port")
    if not host or not port:
        return key, False, "noport"
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
        af, _, _, _, sa = infos[0]
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(2.5)
        s.connect(sa)
        s.close()
        return key, True, ""
    except Exception as e:
        return key, False, type(e).__name__


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("links_file", help="file with file:// or http(s) source URLs")
    ap.add_argument("output", nargs="?", default="data/proxies/tcp_live")
    ap.add_argument("--workers", type=int, default=150)
    ap.add_argument("--timeout", type=float, default=2.5)
    args = ap.parse_args()

    keys = _load_keys(args.links_file)
    print(f"TCP prefilter: {len(keys)} keys from {args.links_file}", file=sys.stderr)
    t0 = time.time()
    alive = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for key, ok, err in ex.map(_check, keys):
            if ok:
                alive.append(key)
    elapsed = time.time() - t0
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# TCP reachable — {len(alive)}/{len(keys)} (reachability only, not E2E) — {elapsed:.1f}s\n")
        for key in alive:
            f.write(key + "\n")
    print(f"TCP prefilter done: {len(alive)}/{len(keys)} in {elapsed:.1f}s -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
