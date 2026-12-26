# Exercise 2: software inventory and exposure

**Status:** A scoped version and mitigation exercise ran on Cypress; see [actual results](../reports/2026-12-26-cypress-portfolio-labs.md). The full multi-system assessment and patching workflow below remain planned.

## Objective

Help a fictional company understand what software it operates and prioritize confirmed or potential weaknesses using evidence and business context.

## Problem stack

Inventory can be incomplete; package/version matching can be ambiguous; network reachability differs by asset; and patching may interrupt the service. A catalog match is a lead, not confirmation that an exploit works.

## Planned work

1. Inventory only the systems and services provisioned for the lab, including versions, owners and network reachability.
2. Compare a deliberately chosen test asset with the applicable vendor advisory and, where relevant, CISA's known-exploited catalog.
3. Record whether the conditions are confirmed, unconfirmed, not applicable or remediated, with supporting evidence and collection date.
4. Prioritize using exposure, asset importance, applicability, known exploitation, and operational constraints.
5. Apply a suitable patch or mitigation on the disposable target, then verify the version/configuration and normal service behavior.

## Output

Produce a sanitized findings register and a one-page report showing the evidence, decision, action, retest and any residual uncertainty. Record failures as well as successes. No real organization's vulnerability status is implied by this lab plan.
