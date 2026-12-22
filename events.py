"""Structured security telemetry: one JSON object per line in events.jsonl."""
import datetime
import json
import os
import threading
import time

EVENT_LOG = os.environ.get("EVENT_LOG", "events.jsonl")
_lock = threading.Lock()


def log_event(**fields):
    fields["ts"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    fields["epoch"] = round(time.time(), 1)
    with _lock, open(EVENT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(fields, ensure_ascii=False) + "\n")
    if fields.get("action") != "ALLOW":  # live console feed for demos
        print(f"[{fields.get('action'):<8}] {fields.get('ip')} {fields.get('method')} "
              f"{fields.get('path')} -> {fields.get('category')} ({fields.get('detector')})", flush=True)
