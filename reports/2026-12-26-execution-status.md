# Execution status — 2026-12-26

**Historical status:** The checks below preceded the later Cypress security-job registration and run. See [actual authentication lab results](2026-12-26-cypress-authentication-lab.md) for the current outcome.

## Cypress standby verification at 19:49 UTC

The documented authenticated Cypress parity client successfully verified the active release on the expected host. The standby reported only `modeling.capabilities`, `monitor.snapshot`, and `workers.capabilities`, and explicitly confirmed `worker_submit_denied: true`. Its temporary listener was closed after verification. The live snapshot reported 4,921,077,760 bytes of available memory and 50,374,533,120 bytes free on the state volume.

This verifies the standby and hardware snapshot; it does not register or qualify a cybersecurity exercise. No simulation was submitted or run. A purpose-built, bounded security job must be implemented, registered, and qualified with its inputs and isolation before producing actual lab results.

## Follow-up check at approximately 19:46 UTC

- Orion's control-plane capabilities request still returned `orion_route_unavailable_or_invalid_response`; SSH reported the host down.
- Cypress authenticated as the expected account and host. Windows reported approximately 4.6 GiB free physical memory and 46.6 GiB free on C: at the time of the check. Those are transient observations, not an admission decision.
- Python and Docker command paths were present, and WSL reported version 2. This does not establish that Docker is running, that an isolated lab exists, or that the security workload is qualified.
- The current Cypress parity release pointer identifies source revision `1fc39ac7f29088c6557df16aa906f6d309eb5e8a`. A read-only search of its deployed worker source did not identify a cybersecurity job registration; the documented standby does not allow general job submission. A separately registered and qualified job and its approved project inputs remain necessary.

No exercise was dispatched during this recheck, so there are still no simulation results. The next execution attempt needs a live qualified route, resource admission for the chosen lab, and verified isolation and rollback.

## Result

Research and three exercise plans are available. **No defensive simulation, telemetry replay, Wazuh deployment, detection measurement, or retest was performed.** No lab success, compromise, or incident is claimed.

## Owned-host checks

- Orion: the authenticated control-plane capabilities request returned `orion_route_unavailable_or_invalid_response`. A fresh SSH connectivity check returned `Host is down`; no exact workload qualification was established.
- Cypress: an authenticated SSH identity check returned the expected `laptop-nhfag42p\cypress` account and `LAPTOP-NHFAG42P` host. This proves connectivity and identity, not security-lab job qualification. The available capability and parity documentation describes scoped workloads, including a fixed PCB regression; its general-purpose submit API is disabled. A registered security-simulation job, compatible project inputs, resource admission, and isolated network have not been established.

The Cypress pointer is dated 2026-12-10 and is historical evidence, not a live resource or qualification measurement. These observations reflect the checks on the report date and should be repeated before dispatch.

## Prerequisites for actual simulations

1. Restore Orion's authenticated route or establish a registered, bounded and qualified security-lab workload on Cypress.
2. Verify the exact job, software versions, project inputs, available resources, isolation, rollback and evidence collection.
3. Run the selected scenarios on the admitted owned host, save receipts and sanitized ground-truth/defender evidence, and record all outcomes, including failures.

No cloud compute or GitHub Actions execution is authorized by this project. Source publication alone does not authorize a hosted build.
