#!/usr/bin/env python3
"""Send proxy preflight results to Telegram as a file."""
import os
import re
import requests

BOT_TOKEN = os.environ["TG_BOT_TOKEN"]
CHAT_ID = os.environ["TG_CHAT_ID"]
OUTPUT_FILE = os.environ.get("OUTPUT_FILE", "data/verified/available")

# A network call without a timeout can hang the whole job forever.
HTTP_TIMEOUT_SECONDS = 30


def _post(url: str, **kwargs):
    """POST with a timeout, and an error that never carries the URL.

    The URL contains the bot token, and requests puts the URL into the message
    of every HTTPError/ConnectionError it raises - so the token used to end up
    in the logs. The status (or the exception class) is what the caller needs.
    """
    try:
        response = requests.post(url, timeout=HTTP_TIMEOUT_SECONDS, **kwargs)
    except requests.RequestException as exc:
        raise RuntimeError(f"Telegram request failed: {type(exc).__name__}") from None
    if response.status_code >= 400:
        raise RuntimeError(f"Telegram answered HTTP {response.status_code}")
    return response


def read_stats():
    live, total, updated = 0, 0, ""
    proto_counts = {}
    ru_count = 0
    try:
        with open(OUTPUT_FILE) as f:
            for line in f:
                line = line.strip()
                if line.startswith("# Proxy preflight"):
                    m = re.search(r"(\d+) live / (\d+) total", line)
                    if m:
                        live, total = int(m.group(1)), int(m.group(2))
                elif line.startswith("# Updated:"):
                    updated = line.replace("# Updated:", "").strip()
                elif line and not line.startswith("#"):
                    proto = line.split("://")[0].lower() if "://" in line else "unknown"
                    proto_counts[proto] = proto_counts.get(proto, 0) + 1
    except FileNotFoundError:
        pass
    for ru_path in ("data/verified/available_ru", "proxies_ru.txt"):
        try:
            with open(ru_path) as f:
                ru_count = sum(1 for l in f if l.strip() and not l.strip().startswith("#"))
            break
        except FileNotFoundError:
            pass
    return live, total, updated, proto_counts, ru_count


def main():
    live, total, updated, proto_counts, ru_count = read_stats()

    if live == 0:
        _post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            json={"chat_id": CHAT_ID, "text": f"❌ Proxy Preflight: нет живых прокси\n🕐 {updated or 'unknown'}"}
        )
        return

    proto_str = " | ".join(f"{k}: {v}" for k, v in sorted(proto_counts.items()))
    ru_str = f"\n🇷🇺 RU: {ru_count}" if ru_count else ""
    caption = (
        f"✅ <b>Proxy Preflight — {live} live / {total} total (xray E2E)</b>\n"
        f"🕐 {updated}{ru_str}\n"
        f"📊 {proto_str}"
    )

    with open(OUTPUT_FILE, "rb") as f:
        _post(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendDocument",
            data={"chat_id": CHAT_ID, "caption": caption, "parse_mode": "HTML"},
            files={"document": ("data/proxies/proxies_live.txt", f, "text/plain")},
        )
    print(f"Sent file with {live} live proxies")

    ru_file = "data/verified/available_ru" if os.path.isfile("data/verified/available_ru") else "proxies_ru.txt"
    if ru_count > 0 and os.path.isfile(ru_file):
        with open(ru_file, "rb") as f:
            _post(
                f"https://api.telegram.org/bot{BOT_TOKEN}/sendDocument",
                data={"chat_id": CHAT_ID,
                      "caption": f"🇷🇺 <b>RU proxies — {ru_count} live</b>\n🕐 {updated}",
                      "parse_mode": "HTML"},
                files={"document": ("proxies_ru.txt", f, "text/plain")},
            )


if __name__ == "__main__":
    main()