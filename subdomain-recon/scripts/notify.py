#!/usr/bin/env python3
"""Monitoring diff + Slack/Discord notifications for the subdomain-recon skill.

Two responsibilities:

1. diff  - Compare the current run against the previous snapshot for a domain
           and report newly discovered subdomains and interesting findings.
2. notify - Post a message to a Slack or Discord incoming webhook.

Usage:
  notify.py diff <workspace>/<domain>
  notify.py notify --text "message"        # webhook from env
  notify.py monitor <workspace>/<domain>   # diff, then notify if changes

Webhook is taken from RECON_SLACK_WEBHOOK or RECON_DISCORD_WEBHOOK.
With no webhook set, `notify` runs in dry-run mode and prints the payload.
Snapshots are stored at <workspace>/<domain>/.snapshots/ so a diff is
available on the next run (enables --monitor style daily tracking).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_results(target: str) -> tuple[dict, Path]:
    path = Path(target).expanduser().resolve()
    if path.is_dir():
        path = path / "results.json"
    if not path.exists():
        raise SystemExit(f"results.json not found at {path}")
    return json.loads(path.read_text(encoding="utf-8")), path.parent


def compute_diff(results: dict, out_dir: Path) -> dict:
    snap_dir = out_dir / ".snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    current = {h.get("input", "") for h in results.get("hosts", [])}
    current |= set(_read_lines(out_dir / "subdomains.txt"))
    current.discard("")

    snapshots = sorted(snap_dir.glob("*.json"))
    previous: set[str] = set()
    if snapshots:
        prev_data = json.loads(snapshots[-1].read_text(encoding="utf-8"))
        previous = set(prev_data.get("subdomains", []))

    new = sorted(current - previous)
    removed = sorted(previous - current)

    interesting = []
    for h in results.get("hosts", []):
        if h.get("input", "") in new and h.get("tags"):
            interesting.append({
                "host": h.get("input", ""),
                "url": h.get("url", ""),
                "tags": h.get("tags", []),
                "risk": h.get("risk", "INFO"),
            })

    # persist a new snapshot
    stamp = now_iso().replace(":", "").replace("-", "")
    (snap_dir / f"{stamp}.json").write_text(
        json.dumps({"generated_at": now_iso(), "subdomains": sorted(current)}, indent=2),
        encoding="utf-8",
    )

    return {
        "domain": results.get("domain", ""),
        "previous_count": len(previous),
        "current_count": len(current),
        "new": new,
        "removed": removed,
        "interesting_new": interesting,
        "had_baseline": bool(snapshots),
    }


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def format_message(diff: dict) -> str:
    domain = diff.get("domain", "")
    if not diff.get("had_baseline"):
        return (f"Recon baseline established for {domain}: "
                f"{diff.get('current_count', 0)} subdomains tracked.")
    lines = [f"Recon update for {domain}",
             f"Previous: {diff['previous_count']}  ->  Current: {diff['current_count']}"]
    if diff["new"]:
        lines.append(f"New ({len(diff['new'])}): " + ", ".join(diff["new"][:20]))
    if diff["removed"]:
        lines.append(f"Gone ({len(diff['removed'])}): " + ", ".join(diff["removed"][:20]))
    for item in diff.get("interesting_new", [])[:10]:
        lines.append(f"[{item['risk']}] {item['host']} — {', '.join(item['tags'])}")
    if not diff["new"] and not diff["removed"]:
        lines.append("No changes since last run.")
    return "\n".join(lines)


def get_webhook() -> tuple[str | None, str | None]:
    slack = os.environ.get("RECON_SLACK_WEBHOOK")
    discord = os.environ.get("RECON_DISCORD_WEBHOOK")
    if slack:
        return "slack", slack
    if discord:
        return "discord", discord
    return None, None


def send_webhook(text: str) -> bool:
    kind, url = get_webhook()
    if not url:
        print("[notify] DRY RUN (no webhook configured). Payload:\n" + text)
        return False
    payload = {"content": text} if kind == "discord" else {"text": text}
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            ok = 200 <= resp.status < 300
            print(f"[notify] {kind} webhook -> HTTP {resp.status}")
            return ok
    except Exception as exc:  # noqa: BLE001
        print(f"[notify] webhook failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Recon monitoring diff + notifications")
    sub = parser.add_subparsers(dest="command", required=True)

    p_diff = sub.add_parser("diff", help="Diff current run vs previous snapshot")
    p_diff.add_argument("target")

    p_notify = sub.add_parser("notify", help="Send a webhook message")
    p_notify.add_argument("--text", required=True)

    p_monitor = sub.add_parser("monitor", help="Diff then notify if there are changes")
    p_monitor.add_argument("target")
    p_monitor.add_argument("--always", action="store_true", help="Notify even with no changes")

    args = parser.parse_args()

    if args.command == "diff":
        results, out_dir = load_results(args.target)
        diff = compute_diff(results, out_dir)
        print(json.dumps(diff, indent=2))
    elif args.command == "notify":
        send_webhook(args.text)
    elif args.command == "monitor":
        results, out_dir = load_results(args.target)
        diff = compute_diff(results, out_dir)
        message = format_message(diff)
        changed = bool(diff["new"] or diff["removed"] or not diff["had_baseline"])
        if changed or args.always:
            send_webhook(message)
        else:
            print("[notify] no changes; skipping notification")
        print(json.dumps(diff, indent=2))


if __name__ == "__main__":
    main()
