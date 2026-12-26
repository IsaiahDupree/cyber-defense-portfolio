# Exercise 3: web application investigation

**Status:** A toy object-authorization exercise ran on Cypress; see [actual results](../reports/2026-12-26-cypress-portfolio-labs.md). The separate Juice Shop deployment and full application assessment below remain planned.

## Objective

Demonstrate how a test application weakness affects a fictional business and how a defender validates a mitigation.

## Problem stack

The web application handles test customer records; it is intentionally insecure; application logs might not contain sufficient investigation context; and any fix needs to preserve legitimate behavior.

## Planned work

Deploy OWASP Juice Shop only within an isolated, qualified lab; use test data and one documented training scenario. Before any test, verify network boundaries, snapshots, logs, timestamps and permitted scope. Record the controlled scenario and resulting application and monitoring evidence. Where a fix in the training application is impractical, demonstrate the corresponding corrected design in a separate test app or document a defensible mitigation and its limitations. Retest both the security condition and legitimate behavior.

Publish a sanitized data-flow diagram, root-cause explanation, before/after evidence and a candid list of gaps. Do not represent this plan as a completed application-security assessment.
