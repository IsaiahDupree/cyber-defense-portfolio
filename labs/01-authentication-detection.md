# Exercise 1: suspicious authentication detection

**Status:** A bounded single-host version was executed on Cypress; see [actual results and limitations](../reports/2026-12-26-cypress-authentication-lab.md). The separate monitored-server and security-platform setup described below has not been executed.

## Objective and story

A small fictional company needs to recognize suspicious attempts to access a server without overwhelming its analyst with ordinary user mistakes.

1. Authentication events exist only on the server.
2. Once events are collected, ordinary failures can resemble suspicious activity.
3. Even a real alert is not proof that an account was compromised.
4. Automatic account lockout or blocking can interrupt legitimate work.

## Setup and procedure

Use a qualified owned-host route with a disposable isolated network, one monitored test server, one test client, a monitoring station and dedicated test accounts. Verify isolation, clean snapshots, synchronized clocks, logging, and that no production identity or data is present. Record versions, configuration, test scope and a unique run ID.

First verify that a normal successful login and an ordinary failed login arrive in the monitoring system. Then perform a pre-reviewed, bounded sequence of failed test-account logins and a separate benign sequence. Record the ground-truth timestamps independently from the defender logs. Review a suitable Sigma rule or create an appropriate rule in the actual monitoring platform. Test initial behavior, tune if justified, then repeat all cases, including a legitimate login. Restore and remove test assets per the approved host procedure.

## Evidence to retain

| Scenario | Expected event | Observed event | Alert? | Notes |
|---|---|---|---|---|
| Legitimate login | Successful authentication | Not run | Not run | Baseline |
| Ordinary mistake | Failed authentication | Not run | Not run | Benign case |
| Controlled repeated failures | Failed authentications | Not run | Not run | Defined test window |
| Retest after tuning | Same cases repeated | Not run | Not run | Record rule version |

Preserve sanitized event excerpts, rule version, platform configuration, timestamps, test count and resulting alerts. Explain any misses and false positives. Counts and timing are measured during the run; this plan makes no numerical claims.

## Interview angle

Explain why the original telemetry was insufficient, how you tested for visibility, what tradeoff you made when tuning the rule, and what remained unknown. This exercise can support SOC analyst or detection engineering interviews, subject to actual execution and the candidate's own contribution.
