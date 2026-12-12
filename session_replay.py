#!/usr/bin/env python3
"""
SSH Session Replay (Secured & Cleaned)
======================================
Replays attacker SSH sessions from Cowrie JSON logs.
Shows keystrokes in real-time with timing, or instant mode.

Usage:
  python3 session_replay.py                # List all sessions
  python3 session_replay.py <session_id>       # Replay a session (real-time)
  python3 session_replay.py <session_id> -f    # Replay fast (no delays)
  python3 session_replay.py <session_id> -e    # Export to text file

Options:
  -f, --fast        replay with no delays
  -e, --export      also write the replay to logs_and_reports/session_replays/
  -s, --speed N     replay speed multiplier (default: REPLAY_SPEED or 1.0)
  --log PATH        cowrie.json to read (default: COWRIE_LOG_PATH)
"""

import argparse
import json
import sys
import time
import os
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

# ==============================================================================
# CONFIG & SECURE ENV VARIABLES
# ==============================================================================

PROJECT_ROOT = os.getenv("PROJECT_ROOT")

if not PROJECT_ROOT:
    print("[FATAL ERROR] Missing required environment variable: PROJECT_ROOT", file=sys.stderr)
    print("[FATAL ERROR] Ensure your .env file is populated correctly.", file=sys.stderr)
    sys.exit(1)

COWRIE_LOG = os.getenv(
    "COWRIE_LOG_PATH",
    "/var/lib/docker/volumes/docker_cowrie-var/_data/log/cowrie/cowrie.json"
)
EXPORT_DIR = os.path.join(PROJECT_ROOT, "logs_and_reports/session_replays")
SPEED      = float(os.getenv("REPLAY_SPEED", "1.0"))

os.makedirs(EXPORT_DIR, exist_ok=True)

EPOCH = datetime.min.replace(tzinfo=timezone.utc)

# ==============================================================================
# LOG READING
# ==============================================================================

def iter_events(path):
    """Yields the JSON events of cowrie.json, skipping lines that do not parse."""
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                yield event

def event_time(event):
    """Parses Cowrie's ISO timestamp; returns None when it is missing or broken."""
    raw = str(event.get("timestamp", "") or "")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None

def session_events(path, session_id):
    """All events of one session, oldest first."""
    events = [e for e in iter_events(path) if e.get("session") == session_id]
    events.sort(key=lambda e: event_time(e) or EPOCH)
    return events

# ==============================================================================
# LISTING
# ==============================================================================

def load_sessions(path):
    """Returns {session_id: summary} for every session in the log."""
    sessions = {}
    for event in iter_events(path):
        sid = event.get("session")
        if not sid:
            continue
        summary = sessions.setdefault(sid, {
            "start": None, "end": None, "src_ip": "?", "protocol": "",
            "events": 0, "commands": 0, "logins": 0,
        })
        summary["events"] += 1
        summary["src_ip"] = event.get("src_ip") or summary["src_ip"]
        summary["protocol"] = event.get("protocol") or summary["protocol"]

        ts = event_time(event)
        if ts:
            if summary["start"] is None or ts < summary["start"]:
                summary["start"] = ts
            if summary["end"] is None or ts > summary["end"]:
                summary["end"] = ts

        eventid = event.get("eventid", "")
        if eventid == "cowrie.command.input":
            summary["commands"] += 1
        elif eventid == "cowrie.login.success":
            summary["logins"] += 1
    return sessions

def list_sessions(path):
    sessions = load_sessions(path)
    if not sessions:
        print(f"No sessions found in {path}")
        return 0

    print(f"{len(sessions)} session(s) in {path}")
    print(f"{'SESSION':<14} {'START (UTC)':<20} {'DURATION':>9} "
          f"{'EVENTS':>7} {'CMDS':>5} {'LOGINS':>7}  SOURCE")
    ordered = sorted(sessions.items(),
                     key=lambda kv: kv[1]["start"] or EPOCH, reverse=True)
    for sid, s in ordered:
        start = s["start"].strftime("%Y-%m-%d %H:%M:%S") if s["start"] else "?"
        if s["start"] and s["end"]:
            duration = f"{int((s['end'] - s['start']).total_seconds())}s"
        else:
            duration = "?"
        print(f"{sid:<14} {start:<20} {duration:>9} {s['events']:>7} "
              f"{s['commands']:>5} {s['logins']:>7}  {s['src_ip']}")
    print("\nReplay one with: python3 session_replay.py <session_id> [-f] [-e]")
    return 0

# ==============================================================================
# REPLAY
# ==============================================================================

def format_event(event):
    """One readable line per Cowrie event."""
    eventid = str(event.get("eventid", "?"))
    stamp = (event_time(event) or datetime.now(timezone.utc)).strftime("%H:%M:%S")

    if eventid == "cowrie.command.input":
        return f"[{stamp}] $ {event.get('input', '')}"
    if eventid in ("cowrie.login.failed", "cowrie.login.success"):
        result = "OK" if eventid.endswith("success") else "FAILED"
        return (f"[{stamp}] login {result}: "
                f"{event.get('username', '?')}:{event.get('password', '?')}")
    if eventid == "cowrie.session.connect":
        return (f"[{stamp}] connect {event.get('src_ip', '?')}:"
                f"{event.get('src_port', '?')} -> {event.get('dst_port', '?')}")
    if eventid == "cowrie.session.closed":
        return f"[{stamp}] session closed"
    if eventid == "cowrie.client.version":
        return f"[{stamp}] client: {event.get('version', '?')}"
    if eventid == "cowrie.session.file_download":
        return f"[{stamp}] download: {event.get('url') or event.get('filename', '?')}"
    if eventid == "cowrie.session.file_upload":
        return f"[{stamp}] upload: {event.get('filename', '?')}"
    return f"[{stamp}] {eventid}"

def export_replay(path, session_id, lines):
    stamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    out = os.path.join(EXPORT_DIR, f"session_{session_id}_{stamp}.txt")
    header = [
        f"# Cowrie session replay: {session_id}",
        f"# Source log : {path}",
        f"# Exported   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"# Events     : {len(lines)}",
        "",
    ]
    with open(out, "w", encoding="utf-8", errors="replace") as f:
        f.write("\n".join(header + lines) + "\n")
    return out

def replay(path, session_id, speed=1.0, fast=False, export=False):
    events = session_events(path, session_id)
    if not events:
        print(f"[ERROR] Session {session_id} not found in {path}", file=sys.stderr)
        return 1

    speed = max(float(speed), 0.01)
    lines = []
    previous = None
    for event in events:
        ts = event_time(event)
        if previous and ts and not fast:
            delay = max(0.0, (ts - previous).total_seconds())
            if delay:
                time.sleep(delay / speed)
        line = format_event(event)
        lines.append(line)
        print(line, flush=True)
        if ts:
            previous = ts

    if export:
        print(f"\n[+] Exported to {export_replay(path, session_id, lines)}")
    return 0

# ==============================================================================
# ENTRY POINT
# ==============================================================================

def main(argv):
    parser = argparse.ArgumentParser(
        description="List and replay Cowrie SSH sessions from cowrie.json")
    parser.add_argument("session", nargs="?",
                        help="session id to replay (omit to list every session)")
    parser.add_argument("-f", "--fast", action="store_true",
                        help="replay with no delays")
    parser.add_argument("-e", "--export", action="store_true",
                        help="also write the replay to logs_and_reports/session_replays/")
    parser.add_argument("-s", "--speed", type=float, default=SPEED,
                        help="replay speed multiplier (default: REPLAY_SPEED or 1.0)")
    parser.add_argument("--log", default=COWRIE_LOG, help="cowrie.json to read")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.log):
        print(f"[ERROR] Cowrie log not found: {args.log}", file=sys.stderr)
        print("[ERROR] Set COWRIE_LOG_PATH in .env to the cowrie.json file.", file=sys.stderr)
        return 1

    if not args.session:
        return list_sessions(args.log)
    return replay(args.log, args.session, speed=args.speed,
                  fast=args.fast, export=args.export)

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
