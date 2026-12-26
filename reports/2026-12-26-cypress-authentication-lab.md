# Cypress authentication-detection lab: actual results

**Executed:** 2026-12-26, 20:04 UTC. **Scope:** four controlled cases against a disposable, single-host test service on Cypress. **Run:** `145a2c04fc1f4c3fbab1a36d71d59d46`.

## Objective and problem stack

The goal was to recognize repeated failed logins without treating every ordinary user mistake as suspicious. First, a test application needed to record authentication events. Next, a threshold sensitive enough to detect repeated failures also flagged an ordinary sequence of mistakes. The threshold was adjusted and the two scenarios were repeated to see the tradeoff.

## What ran

The registered `security-auth-lab` qualification started a temporary HTTP login service bound only to `127.0.0.1` on Cypress. It generated a disposable test password in memory, sent real HTTP requests from a local client, and recorded the application's success/failure events to JSONL. The password was not recorded. An offline rule then examined each case's events separately in a 60-second window. A successful login reset the failure episode.

The cases and expected outcomes were defined before requests were sent. The first two cases used a threshold of three failures; the repeat used five. The case labels describe the **test intent**, not evidence of a real attacker.

| Case | Requests and observed responses | Threshold | Result |
|---|---|---:|---|
| Baseline benign | Three failed logins (401), then one successful login (200) | 3 | Alert on the third failure; false positive for this benign case. |
| Baseline suspicious | Six failed logins (401) | 3 | Alert on the third failure. |
| Tuned benign | Three failed logins (401), then one successful login (200) | 5 | No alert. |
| Tuned suspicious | Six failed logins (401) | 5 | Alert on the fifth failure. |

All **20 expected application events** were recorded. The run reported a clean listener shutdown. An independent readback checked both evidence-file hashes, event sequence numbers, scenario boundaries, HTTP statuses, planned outcomes, and alert positions.

## What the result means

For these four cases, raising the threshold removed one benign alert while preserving detection of the six-failure suspicious case. It also delayed that alert from the third failure to the fifth, and it would not flag a sequence of only three or four failures. The event counts are small and selected for demonstration; they are not an estimate of production detection quality or false-positive rates.

The analysis ran **offline after each case**, not as a real-time alerting pipeline. Both client and application ran on one host; loopback binding is not a separate virtual network or VM. The log source was the purpose-built test application, not operating-system authentication logs or Wazuh. No Atomic Red Team or Sigma rule was executed, no exploit was demonstrated, and no real account or organization was assessed. Each case was evaluated as a separate sequence, so cross-case correlation was not measured.

## Evidence and source

- [Application authentication events](evidence/2026-12-26-cypress-auth/auth-events.jsonl): 20 synthetic-account events generated during the run.
- [Scenario ground truth](evidence/2026-12-26-cypress-auth/ground-truth.json): case definitions saved before the requests.
- [Sanitized qualification receipt](evidence/2026-12-26-cypress-auth/public-receipt.json): actual case results, source revision, run ID and artifact hashes. It omits host/account and resource details from the original receipt; its recorded original-receipt hash identifies that private source.
- [Exact lab module](../code/security_auth_lab.py): byte-for-byte copy of the module used by the job. SHA-256: `1e0b23ea5808c83f320af7befd231679412227db6942127ab20c9abe11ba2b18`. This module imports the private Cypress deployment framework and is published for inspection; it is not a standalone installer.
- [Offline evidence verifier](../code/verify_run.py): run `python3 code/verify_run.py` from the repository root to independently check the evidence hashes, scenario outcomes and alert positions. It checks the retained records; it does not rerun the Cypress simulation.

The source revision was `92f6615808bc0eaf04c1af2f5111e621812f40ca`; the dedicated registered Cypress release archive had SHA-256 `98251ec2fa45408061827d158d52749a37db14c740e1be6259b16bc9cde26b54`. Cypress admission required at least 2 GiB of available memory and free disk. The existing shared release was verified separately after registration. The named qualification runs through the authenticated Cypress deployment client and its dedicated profile; it is not a general-purpose worker API.

## Interview discussion

“We set out to detect repeated login failures. A three-failure rule detected the suspicious test, but it also flagged a user who mistyped a password three times. We raised the threshold to five and reran both cases: the benign case stopped alerting and the six-failure case still triggered. That improved the result for this tiny test set, but detection came later and shorter attacks would be missed. The next step is to test more patterns and real host telemetry before making production claims.”

Attribute the work accurately: this is a lab prepared for Erik, not a claim that Erik performed it.
