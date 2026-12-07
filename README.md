# Proxy subscription check — ready lists

Generated: 2026-12-07T02:44:56Z
Host: nl1.nodaroo.fun / public IP: 164.152.123.70
Backend: xray-knife / sources: 1
Tested: 38625 / live: 1647 (RU: 11, other: 1636) / dead: 29185 / duplicate exits: 7793
Speed measured: 789 / download median: 106.283 Mbps / max: 2155.503 Mbps
Duration: 2952.2 s

## Files

- `subscriptions_live.txt` — all live nodes (raw subscription links).
- `subscriptions_ru.txt` — live nodes with a RU exit IP.
- `subscriptions_other.txt` — live nodes with a non-RU exit IP.
- `subscriptions_top.txt` — top 50 live nodes by latency.
- `subscriptions_fastest.txt` — top 100 live nodes by measured download speed.
- `live_speed.csv` — live nodes with latency, download/upload and speed status.
- `dead.csv` — every tested node that did not pass, with the checker's error.
- `report.json` — full per-node report (live + dead + speed fields).
- `summary.json` — counts and speed statistics.
- `run_meta.json` — machine-readable run metadata (host, IP, commit, counts).

## Notes

- A node is counted as live only when the checker established a real tunnel and
  measured an exit IP. A missing exit IP is not "live".
- Speed is a single Cloudflare speedtest snapshot (2 MB per direction, 10 s window).
  It is a point-in-time measurement, not a guarantee. Some live nodes show
  `speed_status=partial` or `failed` because the speedtest itself failed; they stay
  in the live list.
- `dead.csv` contains failures from one run. A failure can be transient or node-specific;
  re-run before relying on a short list for a long period.
