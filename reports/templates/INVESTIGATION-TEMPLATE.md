# AEGIS-YYYY-NNN | Investigation Title

> **Template instructions:** Replace every square-bracketed placeholder.
> Do not invent missing information. Use `Unknown`, `Not recorded`,
> `Not collected`, `Pending verification`, or `Not applicable` where appropriate.
> Remove instructional text before approving the final report.

## 1. Case Identification

| Field | Details |
|---|---|
| Case ID | AEGIS-YYYY-NNN |
| Title | [Investigation title] |
| Date opened | [YYYY-MM-DD] |
| Last updated | [YYYY-MM-DD] |
| Analyst | [Name or assigned analyst/team] |
| Reviewer | [Name / Not assigned] |
| Status | Open / In progress / Preliminary assessment completed / Completed / Closed |
| Verdict | Pending |
| Confidence | Not yet assessed |
| Classification | [Internal / Confidential / Public / Other] |

**Case status definitions:**
- Open: Investigation formally initiated.
- In progress: Investigation activities are ongoing.
- Preliminary assessment completed: An initial assessment exists,
  but further work may remain.
- Completed: Investigation objectives and reporting activities
  are complete.
- Closed: Formal administrative closure has been authorised
  and recorded.

Completion does not automatically mean formal closure.

**Date and timestamp rules:**
- Date opened is the date the investigation was formally initiated.
- Last updated changes whenever a substantive report update is made.
- Use ISO 8601 dates (`YYYY-MM-DD`).
- Preserve source-provided timestamps and their original timezone offsets.
- Distinguish event time from collection or recording time.
- If the source timezone is unknown, record it as unknown; never assume UTC.
- Record Aegis-generated timestamps in UTC (`Z`).
- Where a UTC conversion is useful, preserve the original timestamp
  alongside the converted value.

## 2. Situation

### Background
[Describe what triggered the investigation, who reported it, and when.]

### Objective
[State the questions the investigation must answer.]

### Scope
[Identify the URLs, domains, IP addresses, systems, files, accounts,
events or activities being examined.]

### Authorisation and boundaries
[Record the authority to investigate, permitted activities,
restrictions and excluded activities.]

## 3. Symptoms and Initial Indicators

Record the information that prompted the investigation.

| Indicator ID | Reported or observed indicator | Origin | First reported / observed | Verification status |
|---|---|---|---|---|
| IND-001 | [Description] | [Reporter / system / source] | [Timestamp or Not recorded] | Reported / Verified / Unverified |

Distinguish between:
- Information reported by another person.
- Information directly observed by the analyst.
- Information independently verified using another source.

Do not treat an allegation as an established fact.

## 4. Evidence Register

Maintain a unique Evidence ID for every collected evidence item.

| Evidence ID | Description | Source | Collection time (ISO 8601) | Integrity status |
|---|---|---|---|---|
| E-001 | [Short description] | [Origin] | [Timestamp / Not recorded] | [Status] |

### Detailed Evidence Records

Create one record for each evidence item.

#### Evidence E-001

| Field | Details |
|---|---|
| Description | [What the evidence contains and why it matters] |
| Evidence type | [File / URL / Screenshot / Log / Network capture / Report / Other] |
| Original source | [Originating system, service, URL, device or person] |
| Source reference | [Original location or reference, safely redacted if necessary] |
| Collection time | [ISO 8601 timestamp with original offset / Timezone unknown / Not recorded] |
| Collected by | [Analyst identity or team] |
| Collection method | [How the evidence was acquired] |
| Tool and version | [Tool name and version / Not applicable] |
| Original filename | [Filename / Not applicable] |
| Stored evidence reference | [Vault ID or approved storage reference] |
| Initial SHA-256 | [64-character digest / Not calculated] |
| Post-copy SHA-256 | [64-character digest / Not calculated / Not applicable] |
| Post-copy verification | [Match / Mismatch / Not performed / Failed] |
| Integrity status | [Pending verification / Verified / Mismatch / Verification failed / Not performed] |
| Evidence handling status | [Pending collection / Stored in vault / Quarantined / Retained / Externally released under documented authorisation / Not retained] |
| Limitations | [Known gaps or acquisition restrictions / None identified] |

**Status distinction:** Integrity status records the result of evidence integrity verification. Evidence handling status records the current handling state of the evidence. These statuses are independent and must not be treated as interchangeable.

**Evidence interpretation:**

[Explain what this evidence may establish and what it cannot establish.]

**Collection notes:**

[Record unusual collection circumstances, errors, interruptions or other details relevant to provenance.]

Repeat this detailed record for E-002, E-003 and subsequent evidence.

### Evidence handling requirements

1. Assign a unique Evidence ID.
2. Record the original source and acquisition circumstances.
3. Where evidence is collected as a file or byte stream, calculate its SHA-256 hash at initial collection. If hashing is not applicable or possible, record the reason.
4. Where a collected evidence artifact is copied into the evidence vault, calculate its SHA-256 hash again after copying.
5. Compare the applicable fingerprints and record the result.
6. Quarantine mismatches for investigation. Preserve the original.
7. Verify stored evidence again before analysis.
8. Record custody transfers and access according to the evidence-handling procedure.

Never claim evidence is verified when verification was not performed.

Never include passwords, access tokens, session cookies, private keys
or other secrets in this report.

## 5. Observations

Record directly observed facts without mixing them with interpretation.

| Observation ID | Observation | Evidence reference | Observation time (ISO 8601) | Verification |
|---|---|---|---|---|
| OBS-001 | [What was directly observed] | E-001 | [Timestamp with original offset / Timezone unknown / Not recorded] | [How it was verified] |

For each observation:
- Describe exactly what was seen or measured.
- Identify the supporting evidence.
- Record the observation time separately from the evidence collection time.
- Preserve the original timezone offset where available.
- Distinguish observation from inference.

## 6. Source Reliability

Assess each source independently.

| Source ID | Source description | Reliability | Reasoning |
|---|---|---|---|
| SRC-001 | [Source] | [Rating] | [Evidence-based explanation] |

### Reliability rating guidance

- **High:** Source identity and provenance are established, its history
  is dependable, and its information can be independently corroborated.
- **Moderate:** Source appears credible, but some provenance,
  completeness or corroboration limitations remain.
- **Low:** Source has significant reliability concerns, inconsistencies
  or an unclear origin.
- **Unknown:** Insufficient information exists to assess reliability.

### Required reasoning

For each source, explain:

1. Who or what produced the information?
2. Can its origin be established?
3. Is the information complete and relevant?
4. Can another independent source corroborate it?
5. Are there known biases, limitations or reasons for caution?

A reliability rating without supporting reasoning is incomplete.

**Reliability assessment safeguards:**

- Assess source reliability separately from the accuracy of individual claims.
- Do not treat repeated reporting of the same original information
  as independent corroboration.
- Record the basis and limitations of any corroboration.
- Do not assign a High rating solely because a source is well known
  or widely used.

## 7. Analysis

### Technical findings

[Explain what the evidence indicates.]

### Evidence correlation

[Identify relationships between observations and evidence items.]

**Correlation safeguards:**

- Distinguish temporal or contextual association from demonstrated causation.
- Do not infer malicious intent from an indicator match alone.
- Explain whether each relationship is directly supported,
  inferred, or remains unverified.

### Reasoning chain

For each significant finding, document:

| Element | Explanation |
|---|---|
| Claim | [What is being asserted?] |
| Supporting evidence | [Evidence IDs and observations] |
| Interpretation | [Why does the evidence support the claim?] |
| Alternative explanation | [What else could explain the observation?] |
| Confidence | [High / Moderate / Low, with reasoning] |

**Confidence assessment guidance:**

- High: Strong, relevant and reliable evidence supports the finding, and material alternative explanations have been reasonably addressed.
- Moderate: Relevant evidence supports the finding, but meaningful gaps or unresolved alternative explanations remain.
- Low: Evidence is limited, indirect, conflicting, or insufficiently verified.

Confidence describes the strength of the supporting evidence,
not the severity of the suspected incident.

### Alternative explanations

[Consider reasonable non-malicious explanations.]

### Unresolved questions

[List questions that available evidence cannot answer.]

## 8. Assessment

### Verdict

Select one:

- Confirmed malicious
- Suspicious, requires further investigation
- No confirmed malicious indicators observed
- Inconclusive

### Confidence

Select one:

- High
- Moderate
- Low

### Justification

[Explain why the evidence supports the verdict and confidence level.]

Address:
- Strength and completeness of supporting evidence.
- Contradictory or missing evidence.
- Source reliability.
- Evidence integrity.
- Remaining uncertainty.

**Important:** A clean security scan does not prove that a resource
is safe. Absence of observed malicious indicators is not proof of absence.

## 9. Recommended Actions

List actions in priority order.

| Priority | Recommended action | Purpose | Responsible party | Status |
|---|---|---|---|---|
| High / Medium / Low | [Action] | [Reason] | [Owner / Unassigned] | Pending |

Include relevant cautions and dependencies.

## 10. Reproducibility

Document the commands, tools, versions, configurations and steps
required to reproduce relevant findings.

| Step | Tool / Command | Purpose | Expected result |
|---|---|---|---|
| 1 | [Command or procedure] | [Purpose] | [Expected result] |

Remove secrets and sensitive personal information from commands and output.

## 11. Limitations

Document:

- Evidence that could not be collected.
- Tools or services that were unavailable.
- Tests that were not performed.
- Time or access restrictions.
- Evidence integrity or provenance limitations.
- Any other factor affecting the assessment.

Clearly distinguish known limitations from unverified assumptions.

For each material limitation, explain how it affects the
scope, reliability or confidence of the assessment.

## 12. Success Criteria

State what would count as meeting the investigation objectives.

| Objective | Success condition | Result |
|---|---|---|
| [Objective] | [Measurable condition] | Met / Partially met / Not met / Not assessed |

## 13. Final Conclusion

Summarise:

- What was investigated.
- What was established.
- What remains unknown.
- The final verdict and confidence.
- The most important supporting evidence.
- Recommended next steps.

The final verdict and confidence must be consistent with
Section 8. Document any subsequent change and its justification.

## 14. References

List relevant reports, public sources, vendor documentation,
supporting materials and internal evidence references.

| Reference ID | Title / Description | Source | Access date |
|---|---|---|---|
| REF-001 | [Description] | [URL or document reference] | [YYYY-MM-DD] |

Where available, record the publication date, version or
retrieval details needed to identify the source consulted.

---

## 15. Document Control

| Version | Date | Author | Reviewer | Change description |
|---|---|---|---|---|
| 1.0 | [YYYY-MM-DD] | [Author] | [Reviewer / Not assigned] | Initial report |

### Approval

| Role | Name | Decision | Date |
|---|---|---|---|
| Prepared by | [Name] | Draft / Submitted | [YYYY-MM-DD] |
| Reviewed by | [Name / Not assigned] | Pending / Approved / Rejected | [YYYY-MM-DD] |

### Document status

Draft / Under review / Approved / Superseded

**End of report**
