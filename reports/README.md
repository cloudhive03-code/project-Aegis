# Project Aegis | Investigation Reports

## Purpose

This directory contains documented security investigations conducted
as part of Project Aegis.

Each report should provide a traceable record of:
- The investigation objective and scope.
- Evidence collected and its source.
- Observations and technical analysis.
- Assessment, confidence and limitations.
- Recommended actions.
- Reproducible investigation steps.

## Case Register

| Case ID | Investigation | Status | Report |
|---|---|---|---|
| AEGIS-2026-001 | OnlyFans URL Investigation | Preliminary assessment completed | [Read report](./AEGIS-2026-001-onlyfans-url-investigation.md) |

New investigations should be added to this register.

## Case Numbering

Use the following format:

`AEGIS-YYYY-NNN`

- `AEGIS`: Project identifier.
- `YYYY`: Year the case was opened.
- `NNN`: Sequential case number for that year.

Never reuse a case identifier.

## Report Standards

Every investigation should:

1. Define its objective and authorised scope.
2. Distinguish observations from assumptions and inferences.
3. Identify evidence sources and collection methods.
4. Record timestamps and relevant limitations.
5. Assess source reliability separately from conclusion confidence.
6. State unresolved questions.
7. Provide a defensible conclusion.
8. Include reproducible steps where appropriate.

## Standard Verdicts

| Verdict | Meaning |
|---|---|
| Confirmed malicious | Evidence establishes malicious activity. |
| Suspicious | Indicators warrant further investigation. |
| No confirmed malicious indicators observed | No malicious activity was established within the investigation scope. |
| Inconclusive | Available evidence is insufficient for a defensible conclusion. |

A verdict is not a confidence rating. Confidence describes the strength of the evidence supporting the verdict.

## Evidence Handling

Assign each evidence item a unique identifier:

- `E-001`
- `E-002`
- `E-003`

Record its source, collection time, collection method, integrity information where applicable, and limitations.

Never publish passwords, access tokens, session cookies, private keys, or other secrets in reports or Git history.

Review reports for personal information and sensitive operational details before committing them to a public repository.

## Templates

Reusable investigation template:

[`templates/INVESTIGATION-TEMPLATE.md`](./templates/INVESTIGATION-TEMPLATE.md)

## Status Definitions

- **Open:** Investigation has started.
- **In progress:** Evidence collection or analysis is ongoing.
- **Preliminary assessment completed:** Initial findings documented, but further validation may remain.
- **Completed:** Investigation objectives addressed and final assessment documented.
- **Closed:** Investigation formally concluded and no further action is planned.
