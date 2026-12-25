# Project Aegis \| Security Investigation Report

## Case identification

  Field                Value
  -------------------- --------------------------------------------
  Case ID              AEGIS-2026-001
  Case title           Investigation of an anonymised web resource
  Target URL           `[REDACTED target URL]`
  Target domain        `[REDACTED]`
  Investigation date   29 November 2026
  Analyst              Project Aegis
  Case status          Preliminary assessment completed
  Assessment           No confirmed malicious indicators observed

## 1. Situation

A URL associated with an anonymised web resource was selected for investigation
to determine whether the destination exhibited signs of malicious
activity, suspicious redirection, malware delivery, or payment
diversion.

The URL was deliberately not opened on the analyst's local machine.
Initial investigation relied on VirusTotal and subsequent visual
inspection through Browserling, a remote browser environment.

## 2. Investigation objectives

1.  Examine the URL's reputation and detection results.
2.  Identify its serving infrastructure and DNS characteristics.
3.  Review available URL relationships and external resources.
4.  Observe the page's visible behaviour in a remote browser.
5.  Identify suspicious payment requests, redirects, downloads, or other
    indicators.
6.  Produce an evidence-based assessment with explicit limitations.

## 3. Evidence collected

### Evidence A: VirusTotal URL report

**Report date:** 16 November 2026, 10:41:35 UTC.

  Attribute              Observation
  ---------------------- ------------------------
  Final URL              [REDACTED]
  HTTP status            200
  Serving IP             `[REDACTED shared infrastructure IP]`
  Content type           `text/html`
  Server                 Cloudflare
  Cache status           DYNAMIC
  Response body length   Approximately 17.25 KB
  Detection results      0/93
  Community score        0
  GTI score              14

**Interpretation:**

No security vendor in the reported 93-engine scan flagged the URL at the
time of that analysis.

The vendor classifications describe the resource's broad content category. They are not equivalent to malware or phishing detections.

The GTI score is not a percentage probability of maliciousness.

**Evidence limitation:** This report is dated 16 November 2026 and does
not establish the URL's current reputation.

### Evidence B: HTTP security headers

The report exposed these headers:

-   `X-Frame-Options: DENY`
-   `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
-   `X-Content-Type-Options: nosniff`
-   `Referrer-Policy: strict-origin-when-cross-origin`
-   `Cross-Origin-Opener-Policy: same-origin-allow-popups`

**Interpretation:**

These headers are consistent with common browser security controls.
Their presence is positive evidence of certain security configurations,
but does not establish that every page, script, or account on the
platform is safe.

### Evidence C: URL relationships and external resources

The VirusTotal relationship information included:

-   Static JavaScript and CSS resources hosted under
    `[REDACTED platform resource hostname]`.
-   A Cloudflare Insights beacon script.
-   A `schema.org/LikeAction` reference.
-   No obvious unrelated external domains in the supplied relationship
    list.

Several resources returned HTTP 200. Some had no public-corpus IoC
information available.

**Interpretation:**

The observed resource relationships were broadly consistent with a page
associated with the investigated resource and its supporting infrastructure.

No confirmed malicious external resource was identified in the supplied
results.

**Evidence limitation:** A resource returning HTTP 200 does not
establish that its contents are benign. The complete scripts were not
independently reverse-engineered.

### Evidence D: Cookie observations

The following cookie names were observed:

-   `csrf`
-   `fp`
-   `__cf_bm`
-   `_cfuvid`
-   `c`
-   `sess`
-   `lang`

The `sess` cookie was reported with the Secure and HttpOnly attributes
enabled.

**Interpretation:**

The cookie names are broadly consistent with session handling, anti-CSRF
controls, visitor identification, Cloudflare functionality, and language
preferences.

The exact purpose of every cookie was not established. SameSite
attributes were not reliably available in the copied evidence.

Cookie values are intentionally excluded from this report because
session-related values can be sensitive.

### Evidence E: Remote browser observation

The target was opened using Browserling rather than the analyst's local
browser.

Observed:

-   The page displayed platform branding.
-   No domain change or redirect was observed during the initial page
    load.
-   A subscription offer was displayed.
-   The offer advertised a time-limited promotional discount; the exact terms are omitted.
-   A personalised promotional message was displayed; its wording is omitted for privacy.
-   A Subscribe button was visible.
-   A cookie-consent banner was present.

The subscription offer appeared consistent with the platform's normal
subscription/paywall functionality.

Hovering over the Subscribe button did not expose a destination URL.

**Interpretation:**

No external payment diversion was observed during the limited remote visual inspection.
The presence of a subscription offer alone is not evidence of fraud.

**Evidence limitations:**

-   The login flow was not tested.
-   The Subscribe button's complete action and destination were not
    established.
-   Downloads and pop-ups were not fully tested.
-   The page was not subjected to complete dynamic analysis.
-   Browserling's daily usage limit prevented further remote inspection.

### Evidence F: DNS investigation

The investigated shared-infrastructure IP address is redacted.

The reverse DNS query was:

[REDACTED reverse-DNS query]

Results:

  DNS resolver                  Reverse DNS result
  ----------------------------- ------------------
  Local DNS resolver            NXDOMAIN
  Cloudflare DNS (`1.1.1.1`)     NXDOMAIN
  Google DNS (`8.8.8.8`)        NXDOMAIN

Ordinary DNS resolution was also tested:

``` powershell
Resolve-DnsName cloudflare.com -Server 1.1.1.1
Resolve-DnsName cloudflare.com -Server 8.8.8.8
```

Both resolvers successfully returned A and AAAA records.

**Interpretation:**

The reverse DNS queries consistently returned NXDOMAIN, indicating
that the queried reverse-DNS name did not exist according to the
responses received from the three resolvers.

The successful forward lookups demonstrate that both public DNS
resolvers were responding to ordinary DNS queries.

The missing PTR record is not a malicious indicator.

The IP was previously identified as Cloudflare infrastructure. An IP
belonging to a shared CDN or reverse-proxy provider does not
independently identify the website's origin server or the person
operating an account.

## 4. Symptoms and indicators

  -----------------------------------------------------------------------
  Indicator               Status                  Assessment
  ----------------------- ----------------------- -----------------------
  Antivirus detections    Not observed            0/93 in dated
                                                  VirusTotal report

  Suspicious redirect     Not observed            No domain change during
                                                  initial observation

  External payment        Not observed            Remote observation showed
  diversion                                       platform subscription
                                                  offer

  Malware download        Not established         Downloads not fully
                                                  tested

  Suspicious external     Not identified          Based on supplied
  resources                                       relationships

  Missing PTR record      Observed                Not inherently
                                                  suspicious

  Session cookie          Observed                Secure and HttpOnly
                                                  reported

  Suspicious account      Unknown                 Account ownership and
  activity                                        intent not verified
  -----------------------------------------------------------------------

## 5. Source and reliability assessment

  -----------------------------------------------------------------------
  Source                  Evidence type           Reliability and
                                                  limitation
  ----------------------- ----------------------- -----------------------
  VirusTotal              URL reputation and      Useful aggregated
                          relationships           evidence; dated 16
                                                  November

  Browserling             Remote visual           Useful for visible page
                          observation             behaviour; limited
                                                  interaction

  PowerShell              DNS query results       Directly observed
                                                  resolver responses

  Earlier IP attribution  Infrastructure          Does not identify the
                          ownership               origin server or
                                                  account operator
  -----------------------------------------------------------------------

No single source establishes the overall trustworthiness of the target.

## 6. Selection and assessment

The collected evidence supports the following findings:

-   No malware or phishing detections were reported in the VirusTotal
    scan.
-   No suspicious redirect was observed during the initial remote page
    load.
-   The visible subscription offer appeared consistent with normal
    platform behaviour.
-   The supplied URL relationships did not reveal an obvious malicious
    external resource.
-   The target-specific reverse-DNS query returned NXDOMAIN from all three tested resolvers; this response alone does not establish whether the resource is malicious.

However, the investigation did not establish:

-   The authenticity or identity of the profile operator.
-   Whether the account's content or messages contain malicious links.
-   Whether the Subscribe button initiates an expected transaction.
-   Whether the page behaves differently for authenticated users.
-   Whether malicious behaviour could occur under conditions not tested.

### 6.1 Verdict and confidence assessment

**Verdict:** No confirmed malicious indicators observed.

**Confidence:** Moderate.

**Justification:**

The assessment is supported by multiple observations from VirusTotal, Browserling and direct DNS queries. The available evidence did not establish malicious redirects, malware delivery or external payment diversion within the tested scope.

Confidence remains moderate because dynamic inspection was incomplete. The Subscribe button's destination and behaviour were not verified, authenticated behaviour was not examined, and the identity and intentions of the account operator remain unknown.

The verdict must not be interpreted as proof that the profile or its associated content is safe.

## 7. Solution and recommended action

**Current disposition:** No confirmed malicious indicators observed.
Retain the case as a preliminary assessment rather than declaring the
URL safe.

Recommended next actions:

1.  Preserve subsequent VirusTotal captures separately, recording their actual capture date. These captures show a record last analysed on 14 December 2026 and do not replace the original 16 November observations.
2.  Record the Browserling observations as analyst notes; no screenshot was retained.
3.  Record the exact PowerShell commands and outputs.
4.  Avoid placing cookie values or session tokens in the case record.
5.  Do not submit authenticated URLs or private session data to public
    scanning services.
6.  Reassess if new evidence emerges, especially suspicious messages,
    external payment instructions, downloads, or redirects.

## 8. Simulation and reproducibility

The original target-specific reverse-DNS query has been redacted from this public report. That lookup cannot be reproduced from this copy.

The following commands demonstrate forward DNS resolution against a non-target control domain:

```powershell
Resolve-DnsName cloudflare.com -Server 1.1.1.1

Resolve-DnsName cloudflare.com -Server 8.8.8.8
```

Historical observations recorded during the original investigation:

- Reverse lookup: NXDOMAIN for the redacted target-specific query.
- Forward lookup: successful A and AAAA responses for the control domain.

These are historical observations, not guaranteed future results. The control-domain commands do not reproduce the redacted target lookup.

## 9. Success criteria

This investigation is considered complete at the preliminary-assessment
level because:

-   The target's reported reputation was examined.
-   Available infrastructure and resource relationships were reviewed.
-   Visible page behaviour was inspected remotely.
-   DNS behaviour was tested using three resolvers.
-   Observations were separated from assumptions.
-   Unverified behaviours and investigation limitations were documented.

## 10. Final conclusion

**Conclusion: No confirmed malicious indicators were identified within
the scope of this investigation.**

The available evidence is broadly consistent with a page served through
shared CDN infrastructure, including Cloudflare, displaying a
subscription offer consistent with the observed platform interface.

This is not a certification that the profile, its operator, its
messages, or its linked content are safe.

The case remains a preliminary assessment with incomplete dynamic
coverage.

**Case status:** Preliminary assessment completed; retain for reference
and reopen if new indicators emerge.

## 11. References and supporting evidence

| Reference | Source | Purpose |
|---|---|---|
| REF-001 | VirusTotal URL analysis, 16 November 2026 | URL reputation, HTTP observations and resource relationships |
| REF-002 | Browserling remote browser session; analyst-recorded observations, no screenshot retained | Visual observation of the subscription page |
| REF-003 | Analyst-recorded PowerShell DNS results, 29 November 2026 | Reverse and forward DNS observations |

**Evidence preservation note:** The original November VirusTotal scan artefact, Browserling screenshot and original DNS output files were not retained. Subsequent VirusTotal screenshots were captured on 21 December 2026 and stored separately from this report. They document a later view of the VirusTotal record, not a new analysis performed on 21 December. This report distinguishes historical observations from subsequently preserved material.
