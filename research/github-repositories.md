# Repository research

Reviewed 2026-12-26 using GitHub repository metadata and README files. The revisions below are observed default-branch heads, not a claim that the software was installed or run. Review exact version compatibility, resource use, dependencies, licensing and test behavior before use. No third-party code is vendored here.

| Project and observed revision | What it contributes | Practical fit and caveats |
|---|---|---|
| [Wazuh](https://github.com/wazuh/wazuh/tree/80fe1c3d01d3be9af206794b4bfc4534336a0048) | Agents, central manager, security event analysis, software inventory and alerting. | Candidate defender station; verify compatible agent/server versions and hardware requirements. A software inventory match does not independently prove exploitability. |
| [Sigma](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0) | Shareable, vendor-neutral detection rules. | Good source for explaining log fields, logic and false positives. Rules need suitable telemetry and an appropriate backend; they are not automatically Wazuh rules. Rules use the Detection Rule License 1.1; check individual applicable terms. |
| [pySigma](https://github.com/SigmaHQ/pySigma/tree/fddec9750cf03847250a49dcc613fc14fce4732b) | Python library for parsing and converting Sigma rules. | Useful when converting to a supported query backend. Backend and field mapping must be validated; conversion alone doesn't prove a detection works. GitHub identifies LGPL-2.1; verify terms for intended use. |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6) | Portable behavior tests mapped to ATT&CK. | Candidate controlled test library. Inspect each individual test and dependencies first; tests may change a system or require special privileges. Run only in the approved isolated lab. MIT license. |
| [Security Datasets](https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87) | Public benign and malicious event datasets for research and detection validation. | Useful for replay and comparing detections, subject to dataset provenance, labels, formats, privacy and retention. The repository LICENSE says MIT, while the README also says GPL-3.0: resolve that discrepancy and check individual datasets before redistributing anything. |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop/tree/2ce4a9b3f6eabb27affe2cdb80cee71958142ac2) | Intentionally insecure web application for education. | Candidate isolated application-security target, never exposed publicly or connected to sensitive networks. Some optional challenges require external providers; they are out of scope without separate authorization. MIT license. |

## Recommended integration sequence

1. Qualify an owned-host route and define a disposable network and rollback procedure.
2. Stand up the monitored test server and Wazuh, confirming event collection and time synchronization.
3. Select one reviewed, bounded authentication scenario; record the test plan and expected telemetry before running it.
4. Validate collection, then implement or adapt a compatible detection and repeat both suspicious and benign cases.
5. Record inputs, versions, timestamps, results, misses, false positives, changes, and limitations. Review logs before publication.
6. Add public dataset replay or an isolated web-app exercise only after reviewing its data and component requirements.

External references: [MITRE ATT&CK](https://attack.mitre.org/), [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and [NIST NICE Framework](https://www.nist.gov/itl/applied-cybersecurity/nice/nice-framework-resource-center).
