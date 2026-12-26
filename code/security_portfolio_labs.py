"""Fixed local access-control and software-inventory exercises for Cypress."""
from __future__ import annotations

import json
import pyexpat
import re
import secrets
import sys
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from stage import cypress_identity, hash_file
from standby import monitor_snapshot

MIN_FREE_BYTES = 2 * 1024**3
ADVISORY = "https://www.cve.org/CVERecord?id=CVE-2022-40674"


def expat_match(version: str) -> str:
    match = re.fullmatch(r"expat_(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        return "unknown"
    return "version_match" if tuple(int(value) for value in match.groups()) < (2, 4, 9) else "no_upstream_version_match"


class PortfolioServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, logfile: Path):
        self.logfile = logfile
        self.tokens = {name: secrets.token_urlsafe(24) for name in ("alice", "bob")}
        self.access_check = False
        self.xml_enabled = True
        self.count = 0
        super().__init__(("127.0.0.1", 0), PortfolioHandler)

    def get_request(self):
        client, address = super().get_request()
        client.settimeout(3)
        return client, address


class PortfolioHandler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def respond(self, status: int, body: dict, actor: str, action: str, resource: str) -> None:
        encoded = json.dumps(body, sort_keys=True).encode()
        self.server.count += 1
        event = {"sequence": self.server.count, "at": datetime.now(timezone.utc).isoformat(),
                 "actor": actor, "action": action, "resource": resource, "status": status,
                 "access_check": self.server.access_check, "xml_enabled": self.server.xml_enabled}
        with self.server.logfile.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        if self.client_address[0] != "127.0.0.1" or self.server.count >= 16:
            self.send_error(400)
            return
        authorization = self.headers.get("Authorization", "")
        actor = next((name for name, token in self.server.tokens.items()
                      if authorization == "Bearer " + token), None)
        if actor is None:
            self.respond(401, {"error": "unauthorized"}, "unknown", "read", "unknown")
            return
        resource = self.path.removeprefix("/records/") if self.path.startswith("/records/") else "unknown"
        if resource not in ("alice", "bob"):
            self.respond(404, {"error": "not found"}, actor, "read", "unknown")
        elif self.server.access_check and actor != resource:
            self.respond(403, {"error": "forbidden"}, actor, "read", resource)
        else:
            self.respond(200, {"record": resource + "-lab-record"}, actor, "read", resource)

    def do_POST(self) -> None:
        if self.client_address[0] != "127.0.0.1" or self.path != "/xml" or self.server.count >= 16:
            self.send_error(400)
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 0 < int(length) <= 128:
            self.send_error(400)
            return
        payload = self.rfile.read(int(length))
        if not self.server.xml_enabled:
            self.respond(403, {"error": "disabled"}, "test-client", "xml", "lab-input")
            return
        try:
            node = ET.fromstring(payload)
        except ET.ParseError:
            self.respond(400, {"error": "invalid XML"}, "test-client", "xml", "lab-input")
            return
        self.respond(200, {"tag": node.tag}, "test-client", "xml", "lab-input")


def qualify(work: Path, source_commit: str) -> dict:
    identity = cypress_identity()
    resources = monitor_snapshot(work)
    memory = resources["memory"]
    if not memory or memory.get("available_bytes", 0) < MIN_FREE_BYTES:
        raise RuntimeError("Security labs require at least 2 GiB available memory")
    if resources["state_volume"]["free_bytes"] < MIN_FREE_BYTES:
        raise RuntimeError("Security labs require at least 2 GiB free disk")
    inventory = {"component": "libexpat used by the test interpreter", "reported_version": pyexpat.EXPAT_VERSION,
                 "python_version": sys.version.split()[0], "advisory": "CVE-2022-40674",
                 "advisory_url": ADVISORY, "upstream_fixed_version": "2.4.9",
                 "assessment": expat_match(pyexpat.EXPAT_VERSION),
                 "qualification": "version match only; backports and exploitability not established"}
    inventory_path = work / "inventory.json"
    inventory_path.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    plans = [
        {"name": "before-alice-own", "mode": "before", "actor": "alice", "record": "alice", "expected": 200},
        {"name": "before-bob-own", "mode": "before", "actor": "bob", "record": "bob", "expected": 200},
        {"name": "before-bob-alice", "mode": "before", "actor": "bob", "record": "alice", "expected": 200},
        {"name": "after-alice-own", "mode": "after", "actor": "alice", "record": "alice", "expected": 200},
        {"name": "after-bob-own", "mode": "after", "actor": "bob", "record": "bob", "expected": 200},
        {"name": "after-bob-alice", "mode": "after", "actor": "bob", "record": "alice", "expected": 403},
        {"name": "xml-before", "mode": "xml-before", "actor": "test-client", "record": "lab-input", "expected": 200},
        {"name": "xml-disabled", "mode": "xml-disabled", "actor": "test-client", "record": "lab-input", "expected": 403},
    ]
    ground_path = work / "ground-truth.json"
    ground_path.write_text(json.dumps(plans, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    events_path = work / "events.jsonl"
    server = PortfolioServer(events_path)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    opener = build_opener(ProxyHandler({}))
    results = []
    try:
        for case in plans:
            server.access_check = case["mode"] == "after"
            server.xml_enabled = case["mode"] != "xml-disabled"
            base = f"http://127.0.0.1:{server.server_port}"
            if case["mode"].startswith("xml-"):
                request = Request(base + "/xml", data=b"<record>lab</record>", method="POST")
            else:
                request = Request(base + "/records/" + case["record"],
                                  headers={"Authorization": "Bearer " + server.tokens[case["actor"]]})
            try:
                response = opener.open(request, timeout=3)
            except HTTPError as exc:
                response = exc
            with response:
                body = json.load(response)
                actual = response.code
            result = {"name": case["name"], "expected_status": case["expected"], "observed_status": actual,
                      "record_returned": body.get("record"), "xml_tag_returned": body.get("tag")}
            results.append(result)
            if actual != case["expected"]:
                raise RuntimeError("Unexpected response in " + case["name"])
            if case["mode"].startswith("xml-"):
                if (actual == 200 and body.get("tag") != "record") or (actual == 403 and "tag" in body):
                    raise RuntimeError("Unexpected XML response in " + case["name"])
            elif (actual == 200 and body.get("record") != case["record"] + "-lab-record") or (
                actual == 403 and "record" in body
            ):
                raise RuntimeError("Unexpected record response in " + case["name"])
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    if thread.is_alive() or server.count != len(plans):
        raise RuntimeError("Listener did not close or event count did not match")
    return {"job_type": "security.portfolio_labs_v1", "identity": identity, "source_commit": source_commit,
            "resources_at_admission": resources, "scope": "single host, loopback only, synthetic records",
            "inventory": inventory, "cases": results, "total_events": server.count, "listener_closed": True,
            "artifacts": [{"name": p.name, "bytes": p.stat().st_size, "sha256": hash_file(p)}
                          for p in (events_path, ground_path, inventory_path)]}
