# Cypress access-control and inventory exercises: actual results

**Executed:** 2026-12-26 at 20:17 UTC. **Run:** `60ba7c1bfe4b4e1da07c3ec9d6c858e6`. These are bounded, single-host exercises with synthetic accounts and records; the temporary service was bound only to IPv4 loopback.

## Exercise 2: software inventory and mitigation

The lab inspected the Python interpreter actually used for this run. Its `pyexpat` module reported Expat `2.4.7`. That version is below the upstream `2.4.9` boundary in [CVE-2022-40674](https://www.cve.org/CVERecord?id=CVE-2022-40674); Python's [3.10.8 release announcement](https://discuss.python.org/t/python-versions-3-10-8-3-9-15-3-8-15-3-7-15-now-available/19889) describes the bundled Expat update. This is a **version match for investigation**, not proof that this interpreter is exploitable, that a distributor did not backport a fix, or that a real service is exposed.

The temporary test application received one harmless XML request. Before the mitigation it returned `200` and parsed the sample. After its XML route was disabled, the same sample returned `403`. This demonstrates an access restriction, not a patch: the library version remained unchanged. No malicious XML or exploit was used. The lab did not upgrade or change the shared Python installation.

## Exercise 3: object-level authorization

The test app used two generated, temporary account tokens and two synthetic records. The first version authenticated users but omitted the per-record authorization check; the second version enforced record ownership for this simple test model.

| Test | Before check | After check |
|---|---:|---:|
| Alice reads Alice's test record | 200 | 200 |
| Bob reads Bob's test record | 200 | 200 |
| Bob reads Alice's test record | 200, Alice's synthetic record returned | 403, no record returned |

This illustrates an object-level access-control failure and a fix for the toy app. It is not a test of OWASP Juice Shop or another real product, and it does not prove a general authorization policy is complete. [OWASP's API Security Top 10](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) describes the broader class of issue.

## Evidence and verification

All eight planned HTTP requests produced their expected test responses, and the listener closed. The artifact bytes and SHA-256 hashes were checked after retrieval; event order, case identities, control settings and status codes were checked against the independently saved test plan.

- [Observed application events](evidence/2026-12-26-cypress-portfolio/events.jsonl)
- [Prewritten test cases](evidence/2026-12-26-cypress-portfolio/ground-truth.json)
- [Runtime inventory and advisory match](evidence/2026-12-26-cypress-portfolio/inventory.json)
- [Sanitized qualification receipt](evidence/2026-12-26-cypress-portfolio/public-receipt.json)
- [Exact lab source](../code/security_portfolio_labs.py), SHA-256 `5eae7faa530eff1af1f10f1ededf81185b8c49f42b0e9ae85cd62a4b294160d8`. This file depends on the private Cypress deployment framework; it is provided for inspection rather than as a standalone installer.
- [Offline evidence verifier](../code/verify_portfolio_run.py): run `python3 code/verify_portfolio_run.py` from the repository root to check artifact hashes and case outcomes without rerunning the lab.

The registered source revision was `9cdce6ddc3a83a76e11ef816d62e069d09c55337`, and the dedicated release archive SHA-256 was `149655b272682a1ea52f6a6f034e26c6f3f6b6028d8065d27b52050e21f2dd44`. The [authentication exercise](2026-12-26-cypress-authentication-lab.md) is documented separately. Neither exercise includes a multi-host rack, actual Wazuh deployment, external attack, live third-party data, or real-time SIEM detection.

## Interview discussion

“I investigated whether an app checked that an authenticated user could access a particular record. In the lab, Bob initially received Alice's synthetic record. After adding an ownership check, Bob got a 403 while each user could still access their own record. Separately, I inventoried an XML library and found a version that matched an upstream advisory. I tested blocking the toy XML endpoint as a compensating control, while noting that this neither patched the library nor proved the CVE was exploitable.”

The project was prepared for Erik. Any interview claim should accurately distinguish his own work from material prepared by others.
