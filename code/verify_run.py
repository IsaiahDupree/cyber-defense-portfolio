"""Verify the published Cypress authentication exercise evidence offline."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "reports" / "evidence" / "2026-12-26-cypress-auth"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    receipt = json.loads((EVIDENCE / "public-receipt.json").read_text(encoding="utf-8"))
    evidence = receipt["evidence"]
    require(receipt["ok"] and evidence["listener_closed"], "Qualification did not finish cleanly")
    for artifact in evidence["artifacts"]:
        path = EVIDENCE / artifact["name"]
        data = path.read_bytes()
        require(len(data) == artifact["bytes"], "Artifact size mismatch: " + artifact["name"])
        require(hashlib.sha256(data).hexdigest() == artifact["sha256"], "Artifact hash mismatch: " + artifact["name"])
    source = (ROOT / "code" / "security_auth_lab.py").read_bytes()
    require(hashlib.sha256(source).hexdigest() == receipt["source_file_sha256"], "Source hash mismatch")
    events = [json.loads(line) for line in (EVIDENCE / "auth-events.jsonl").read_text(encoding="utf-8").splitlines()]
    ground = json.loads((EVIDENCE / "ground-truth.json").read_text(encoding="utf-8"))
    require(len(events) == evidence["total_events"], "Event count mismatch")
    require([event["sequence"] for event in events] == list(range(1, len(events) + 1)), "Sequence gap")
    require(len(ground) == len(evidence["cases"]), "Case count mismatch")
    last = 0
    for plan, case in zip(ground, evidence["cases"]):
        require(case["name"] == plan["name"] and case["kind"] == plan["kind"]
                and case["threshold"] == plan["threshold"], "Case identity mismatch")
        require(case["event_first"] == last + 1, "Case boundaries have a gap or overlap")
        rows = events[case["event_first"] - 1:case["event_last"]]
        last = case["event_last"]
        expected_outcomes = ["failure"] * plan["failures"] + (["success"] if plan["success"] else [])
        require([row["outcome"] for row in rows] == expected_outcomes, "Logged outcomes differ from the plan")
        require(case["http_statuses"] == [401] * plan["failures"] + ([200] if plan["success"] else []),
                "HTTP responses differ from the plan")
        failures = rows[:plan["failures"]]
        require(all(row["username"] == failures[0]["username"] for row in failures), "Unexpected account")
        require(failures[-1]["epoch_seconds"] - failures[0]["epoch_seconds"] <= evidence["window_seconds"],
                "Test failures do not fit the reported window")
        alerts = [failures[case["threshold"] - 1]["sequence"]] if len(failures) >= case["threshold"] else []
        require(alerts == [alert["sequence"] for alert in case["alerts"]], "Recorded alert positions differ")
        print("{}: {} events, alert sequences {}".format(case["name"], len(rows), alerts))
    require(last == len(events), "Events were not covered by the cases")
    print("Evidence hashes, outcomes, case boundaries and alert positions verified.")


if __name__ == "__main__":
    main()
