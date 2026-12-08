#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Harvest CYBERPORTAL (warp-gen.cyb-portal.org) CP-* packs into local normalized lists.

Why: the packs are plain-text subscriptions, but a few of them are HTML-escaped
(&amp; instead of &) and the repo's merge step only keeps VLESS+Reality+XTLS-Vision
and hysteria2/hy2. This script does both jobs before data/proxies/links.txt/file:// is read.

Outputs:
  sources_cp/CP-xxx.txt   one normalized key per line (fragment stripped)
  data/subscriptions/sources_cp.json         source metadata (id, updated, counts, sha256)
  links_cp.txt            file:// lines for the existing merge step

Usage:
  python3 scripts/fetch_cyberportal.py
  python3 scripts/fetch_cyberportal.py --packs CP-002,CP-018,CP-027
  python3 scripts/fetch_cyberportal.py --all-protocols   # keep ss/vmess/trojan too
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from lib.parsing import parse_proxy_url
except Exception:  # standalone run outside repo root
    parse_proxy_url = None

INDEX_URL = "https://warp-gen.cyb-portal.org/api/subscriptions"
UA = {"User-Agent": "proxy-preflight/1.0 (cyberportal harvest)"}
SUPPORTED = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")
URI_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>\"']+")


def fetch(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def is_reality_vision(line: str) -> bool:
    if not line.startswith("vless://"):
        return False
    try:
        p = urlsplit(line.split("#", 1)[0])
        q = parse_qs(p.query or "")
        security = (q.get("security", [""])[0] or "").lower()
        flow = (q.get("flow", [""])[0] or "").lower()
        if security != "reality" or flow != "xtls-rprx-vision":
            return False
        sid = (q.get("sid", [""])[0] or "").strip()
        if sid and (not re.fullmatch(r"[0-9a-fA-F]{2,16}", sid) or len(sid) % 2):
            return False
        return True
    except Exception:
        return False


def is_hy2(line: str) -> bool:
    return line.startswith("hysteria2://") or line.startswith("hy2://")


def keep(line: str, rv_only: bool) -> bool:
    if rv_only:
        return is_reality_vision(line) or is_hy2(line)
    return line.startswith(SUPPORTED)


def normalize(line: str) -> str:
    return line.strip().split("#", 1)[0].strip()


def e2e_capable(line: str) -> bool:
    """True если xray E2E для этого протокола проверен в проекте.

    Сейчас E2E включён для VLESS (любой транспорт) и Hysteria2/Hy2.
    VMess/Trojan/SS уходят в TCP-отчёт: их xray-конфиги собираются, но на живых
    публичных узлах E2E пока не подтверждён, а помечать их «мёртвыми» нельзя.
    """
    scheme = line.split("://", 1)[0].lower()
    return scheme in ("vless", "hysteria2", "hy2")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", default=INDEX_URL)
    ap.add_argument("--out-dir", default="sources_cp")
    ap.add_argument("--links-out", default="links_cp.txt")
    ap.add_argument("--tcp-links-out", default="links_tcp_cp.txt")
    ap.add_argument("--packs", default="", help="comma list, e.g. CP-002,CP-018 (default: all)")
    ap.add_argument("--rv-only", action="store_true",
                    help="keep only VLESS Reality+XTLS-Vision and Hysteria2 (legacy behavior)")
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    index = json.loads(fetch(args.index, args.timeout))
    items = index.get("items", [])
    wanted = {p.strip().upper() for p in args.packs.split(",") if p.strip()}
    if wanted:
        items = [it for it in items if it["id"].upper() in wanted]
    if not items:
        print("No matching packs in index", file=sys.stderr)
        return 2

    os.makedirs(args.out_dir, exist_ok=True)
    e2e_dir = os.path.join(args.out_dir, "e2e")
    tcp_dir = os.path.join(args.out_dir, "tcp")
    os.makedirs(e2e_dir, exist_ok=True)
    os.makedirs(tcp_dir, exist_ok=True)
    meta = {
        "index": args.index,
        "indexUpdated": index.get("indexUpdated"),
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "rv-only" if args.rv_only else "all-supported",
        "packs": {},
    }
    links_lines = ["# CYBERPORTAL CP packs — xray E2E candidates"]
    tcp_links_lines = ["# CYBERPORTAL CP packs — TCP-only candidates"]
    total_in = total_kept = total_e2e = total_tcp = 0
    for it in items:
        pid = it["id"]
        url = f"https://warp-gen.cyb-portal.org/{pid}.txt"
        try:
            raw = html.unescape(fetch(url, args.timeout))
        except Exception as e:
            print(f"WARN {pid}: {e}", file=sys.stderr)
            continue
        candidates = [m.group(0).rstrip(".,;)]}") for m in URI_RE.finditer(raw)]
        kept, seen = [], set()
        for line in candidates:
            if not keep(line, args.rv_only):
                continue
            key = normalize(line)
            if key and key not in seen:
                seen.add(key)
                kept.append(key)
        e2e = [l for l in kept if e2e_capable(l)]
        e2e_set = set(e2e)
        tcp = [l for l in kept if l not in e2e_set]
        files = {}
        for sub, arr in (("e2e", e2e), ("tcp", tcp)):
            out = os.path.join(args.out_dir, sub, f"{pid}.txt")
            with open(out, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(arr) + ("\n" if arr else ""))
            files[sub] = out
            (links_lines if sub == "e2e" else tcp_links_lines).append("file://" + os.path.abspath(out))
        meta["packs"][pid] = {
            "file": files,
            "source": url,
            "updated": it.get("updated"),
            "name": it.get("name"),
            "raw": len(candidates),
            "kept": len(kept),
            "e2e": len(e2e),
            "tcp": len(tcp),
            "sha256": hashlib.sha256("\n".join(kept).encode()).hexdigest()[:16],
        }
        total_in += len(candidates)
        total_kept += len(kept)
        total_e2e += len(e2e)
        total_tcp += len(tcp)
        print(f"{pid}: raw={len(candidates):5d} kept={len(kept):5d} e2e={len(e2e):5d} tcp={len(tcp):5d} updated={it.get('updated')}")

    with open(args.links_out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(links_lines) + "\n")
    with open(args.tcp_links_out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(tcp_links_lines) + "\n")
    with open("data/subscriptions/sources_cp.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    print(f"\nTOTAL raw={total_in} kept={total_kept} e2e={total_e2e} tcp={total_tcp} -> {args.out_dir}/, {args.links_out}, {args.tcp_links_out}, data/subscriptions/sources_cp.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
