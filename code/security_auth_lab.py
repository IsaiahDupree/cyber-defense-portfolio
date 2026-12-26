"""A fixed, loopback-only authentication detection exercise for Cypress."""
from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from stage import cypress_identity, hash_file
from standby import monitor_snapshot

JOB_TYPE = "security.auth_detection_lab_v1"
MIN_FREE_BYTES = 2 * 1024**3
WINDOW_SECONDS = 60
MAX_REQUESTS = 32


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def detect(events: list[dict], threshold: int) -> list[dict]:
    """Alert once per account until a successful login resets the episode."""
    failures: dict[str, list[float]] = {}
    alerted: set[str] = set()
    alerts = []
    for event in events:
        username = event["username"]
        if event["outcome"] == "success":
            failures.pop(username, None)
            alerted.discard(username)
            continue
        now = event["epoch_seconds"]
        current = [stamp for stamp in failures.get(username, []) if 0 <= now - stamp <= WINDOW_SECONDS]
        current.append(now)
        failures[username] = current
        if len(current) >= threshold and username not in alerted:
            alerts.append({"sequence": event["sequence"], "at": event["at"], "username": username,
                           "failures_in_window": len(current), "threshold": threshold})
            alerted.add(username)
    return alerts


class LabServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.password = secrets.token_urlsafe(24)
        self.event_count = 0
        super().__init__(("127.0.0.1", 0), LoginHandler)

    def get_request(self):
        client, address = super().get_request()
        client.settimeout(3)
        return client, address


class LoginHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/login" or self.client_address[0] != "127.0.0.1":
            self.send_error(404)
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 0 < int(length) <= 512 or self.server.event_count >= MAX_REQUESTS:
            self.send_error(400)
            return
        try:
            body = json.loads(self.rfile.read(int(length)))
            if not isinstance(body, dict) or set(body) != {"username", "password"}:
                raise ValueError("invalid body")
            user, password = body["username"], body["password"]
            if user != "lab-user" or not isinstance(password, str):
                raise ValueError("invalid test account")
        except (ValueError, UnicodeError):
            self.send_error(400)
            return
        ok = secrets.compare_digest(password, self.server.password)
        self.server.event_count += 1
        event = {"sequence": self.server.event_count, "at": utc_now(), "epoch_seconds": time.time(),
                 "username": user, "outcome": "success" if ok else "failure"}
        with self.server.log_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()


def qualify(work: Path, source_commit: str) -> dict:
    identity = cypress_identity()
    resources = monitor_snapshot(work)
    memory = resources["memory"]
    if not memory or memory.get("available_bytes", 0) < MIN_FREE_BYTES:
        raise RuntimeError("Security lab requires at least 2 GiB available memory")
    if resources["state_volume"]["free_bytes"] < MIN_FREE_BYTES:
        raise RuntimeError("Security lab requires at least 2 GiB free disk")
    events_path = work / "auth-events.jsonl"
    ground_path = work / "ground-truth.json"
    server = LabServer(events_path)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    opener = build_opener(ProxyHandler({}))
    cases = [
        {"name": "baseline-benign", "kind": "benign", "threshold": 3, "failures": 3, "success": True},
        {"name": "baseline-suspicious", "kind": "suspicious", "threshold": 3, "failures": 6, "success": False},
        {"name": "tuned-benign", "kind": "benign", "threshold": 5, "failures": 3, "success": True},
        {"name": "tuned-suspicious", "kind": "suspicious", "threshold": 5, "failures": 6, "success": False},
    ]
    ground_path.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    cases_result = []
    try:
        for case in cases:
            first = server.event_count + 1
            outcomes = []
            for success in [False] * case["failures"] + ([True] if case["success"] else []):
                password = server.password if success else "incorrect-lab-value"
                request = Request(f"http://127.0.0.1:{server.server_port}/login", method="POST",
                                  data=json.dumps({"username": "lab-user", "password": password}).encode(),
                                  headers={"Content-Type": "application/json"})
                try:
                    response = opener.open(request, timeout=3)
                except HTTPError as exc:
                    response = exc
                with response:
                    outcomes.append(response.code)
                    if response.code != (200 if success else 401):
                        raise RuntimeError("Unexpected login response")
            events = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines()]
            selected = [event for event in events if first <= event["sequence"] <= server.event_count]
            if len(selected) != len(outcomes):
                raise RuntimeError("Authentication log is incomplete")
            alerts = detect(selected, case["threshold"])
            cases_result.append({"name": case["name"], "kind": case["kind"], "threshold": case["threshold"],
                                 "event_first": first, "event_last": server.event_count,
                                 "http_statuses": outcomes, "alerts": alerts})
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    if thread.is_alive():
        raise RuntimeError("Security lab listener did not close")
    if len(cases_result) != len(cases):
        raise RuntimeError("Not all lab cases completed")
    return {"job_type": JOB_TYPE, "identity": identity, "source_commit": source_commit,
            "resources_at_admission": resources, "scope": "single host, loopback only; synthetic accounts",
            "collector": "test application JSONL log", "detector": "offline fixed sliding-window analysis",
            "window_seconds": WINDOW_SECONDS, "total_events": server.event_count,
            "cases": cases_result, "listener_closed": True,
            "artifacts": [{"name": p.name, "bytes": p.stat().st_size, "sha256": hash_file(p)}
                          for p in (events_path, ground_path)]}
