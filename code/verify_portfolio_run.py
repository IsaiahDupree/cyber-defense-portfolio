"""Verify retained Cypress inventory and authorization exercise records."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "reports" / "evidence" / "2026-12-26-cypress-portfolio"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    receipt = json.loads((EVIDENCE / "public-receipt.json").read_text(encoding="utf-8"))
    evidence = receipt["evidence"]
    require(receipt["ok"] and evidence["listener_closed"], "Qualification did not close cleanly")
    for artifact in evidence["artifacts"]:
        data = (EVIDENCE / artifact["name"]).read_bytes()
        require(len(data) == artifact["bytes"] and hashlib.sha256(data).hexdigest() == artifact["sha256"],
                "Artifact mismatch: " + artifact["name"])
    source = (ROOT / "code" / "security_portfolio_labs.py").read_bytes()
    require(hashlib.sha256(source).hexdigest() == receipt["source_file_sha256"], "Source hash mismatch")
    events = [json.loads(line) for line in (EVIDENCE / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    plans = json.loads((EVIDENCE / "ground-truth.json").read_text(encoding="utf-8"))
    inventory = json.loads((EVIDENCE / "inventory.json").read_text(encoding="utf-8"))
    require(len(events) == len(plans) == len(evidence["cases"]) == evidence["total_events"], "Case count mismatch")
    require([row["sequence"] for row in events] == list(range(1, len(events) + 1)), "Sequence gap")
    require(inventory == evidence["inventory"], "Inventory mismatch")
    for event, plan, case in zip(events, plans, evidence["cases"]):
        require(case["name"] == plan["name"] and event["status"] == case["observed_status"] == plan["expected"],
                "Response mismatch: " + plan["name"])
        require(event["actor"] == plan["actor"] and event["resource"] == plan["record"],
                "Identity mismatch: " + plan["name"])
        if plan["mode"] in ("before", "after"):
            require(event["access_check"] == (plan["mode"] == "after"), "Authorization setting mismatch")
            expected_record = plan["record"] + "-lab-record" if plan["expected"] == 200 else None
            require(case["record_returned"] == expected_record, "Record response mismatch")
        else:
            require(event["xml_enabled"] == (plan["mode"] == "xml-before"), "XML setting mismatch")
            require(case["xml_tag_returned"] == ("record" if plan["expected"] == 200 else None),
                    "XML response mismatch")
        print("{}: HTTP {}".format(plan["name"], event["status"]))
    print("Artifact hashes, inventory, control settings and response records verified.")


if __name__ == "__main__":
    main()
