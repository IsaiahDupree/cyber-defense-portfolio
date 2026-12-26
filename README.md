# Cyber Defense Portfolio Lab

I made this for Erik after our conversation about cybersecurity and interview storytelling. It's my interpretation of what cybersecurity work could look like: identifying a problem, working through obstacles, testing defenses, and explaining the results. I hope it gives him a starting point for his own ideas and portfolio. — Isaiah Dupree

Research and reproducible exercise plans for a defensive-security interview portfolio. The intended progression is to build a small isolated company network, generate controlled activity, investigate what the defender can observe, remediate a gap, and retest.

**Status: research and exercise design only. No security simulation has been executed and no detection, remediation, or security outcome is claimed.** The host-route checks and exact blockers are in [the execution report](reports/2026-12-26-execution-status.md).

## Start here

- [Open-source repository research and pinned revisions](research/github-repositories.md)
- [Exercise 1: suspicious authentication detection](labs/01-authentication-detection.md)
- [Exercise 2: software inventory and exposure](labs/02-inventory-exposure.md)
- [Exercise 3: web application investigation](labs/03-web-application.md)
- [Interview story and evidence template](labs/interview-template.md)

## Intended architecture

```text
Controlled test workstation --> isolated test network --> test server / web app
                                                           |
                                                           v
                                                security monitoring station
                                                           |
                                                           v
                                             evidence, analysis, and retest
```

These are logical boundaries, not an assertion that separate machines or a working rack already exist. Use owned or explicitly authorized systems, test accounts and non-sensitive data only. Keep intentionally vulnerable applications unreachable from the internet and unrelated networks. Confirm isolation, backup and rollback, and the exact scope of each test before execution.

## Reading results responsibly

Inventory matches are possible exposures, not proof of exploitation. An alert is evidence of an event or rule match, not proof of compromise. Measure detections against a recorded list of tests and disclose missed detections, untested conditions, and operational tradeoffs. Do not publish credentials, personal data, real production logs, or confidential system details.

This repository contains no GitHub Actions workflows or cloud compute setup.
