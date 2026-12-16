# Project Aegis

**A Modular Python Security Incident Management and Evidence-Handling Prototype**

## 1. Overview

Project Aegis is an independent Python cybersecurity engineering project designed to process security logs, identify potentially suspicious activity, create and manage security incidents, and support structured evidence handling.

The project combines two related areas of defensive security engineering:

- **Security incident management:** log parsing, threat-intelligence checks, risk assessment, incident persistence and escalation.
- **Evidence management:** evidence acquisition, SHA-256 integrity verification, quarantine handling, chain-of-custody records and acquisition-operation journaling.

Aegis is developed with an emphasis on modular architecture, explicit validation, secure data handling, testability and maintainability.

It is an evolving educational and engineering prototype. It is not presented as a production SIEM, a deployed forensic platform or an independently operated cloud evidence-preservation service.

## 2. Project Objectives

- Parse and process security log entries.
- Generate and manage security incidents.
- Identify known suspicious IP addresses through threat-intelligence checks.
- Apply risk scores and recommended incident actions.
- Persist incident records and manage incident status.
- Generate notifications when escalation is required.
- Support evidence acquisition and SHA-256 integrity comparison.
- Preserve evidence copies and quarantine integrity mismatches.
- Maintain hash-chained evidence custody and quarantine audit records.
- Journal acquisition operations and validate their recorded state transitions.
- Explore signed remote checkpointing through a local simulator.
- Establish a testable foundation for future detection and SIEM-related development.

## 3. Architecture

Aegis separates application responsibilities into focused modules.

### Incident management

| Module | Responsibility |
|---|---|
| `aegis.py` | Application facade |
| `service.py` | Core incident-processing logic |
| `incident.py` | Incident model and lifecycle |
| `log_parser.py` | Security log parsing |
| `threat.py` | Threat-intelligence checks |
| `incident_id.py` | Incident ID generation |
| `repos.py` | JSON incident persistence |
| `alert.py` | Notification services |
| `audit.py` | Audit logging |
| `notification_retry.py` | Notification retry mechanisms |
| `models.py` | Supporting data models |
| `main.py` | Application entry point |
| `exceptions.py` | Application-specific exceptions |

### Evidence management

| Module | Responsibility |
|---|---|
| `evidence_vault.py` | Evidence vault initialization and directory structure |
| `evidence_paths.py` | Evidence path handling and validation |
| `evidence_registry.py` | Evidence metadata registration and persistence |
| `evidence_integrity.py` | SHA-256 calculation and comparison |
| `evidence_acquisition.py` | Coordinates evidence acquisition and verification |
| `acquisition_journal.py` | Records acquisition events and validates operation history |
| `acquisition_manifest.py` | Creates and verifies acquisition manifests |
| `acquisition_transaction.py` | Coordinates manifest creation and journal startup under a transaction lock |
| `custody.py` | Evidence chain-of-custody records |
| `quarantine_registry.py` | Quarantine records and review lifecycle |
| `quarantine_audit.py` | Quarantine audit history and checkpoint validation |
| `quarantine_transaction.py` | Coordinates quarantine operations |

### Checkpoint simulation

| Module | Responsibility |
|---|---|
| `remote_checkpoint.py` | Local remote-checkpoint simulation, submission validation and signed receipt verification |

The architecture uses dependency injection where appropriate to keep components independently testable and to make dependencies explicit.

## 4. Incident Management Workflow

The incident-processing workflow follows this general sequence:

1. Receive a security log.
2. Parse the log into structured data.
3. Check for an existing incident ID.
4. Create an incident.
5. Perform a threat-intelligence check.
6. Apply threat-intelligence results and risk assessment.
7. Persist the incident.
8. Trigger a notification when escalation is required.

Incident risk scores and recommended actions support prioritisation:

| Severity | Score | Recommended action |
|---|---:|---|
| CRITICAL | 10 | Escalate |
| WARNING | 5 | Investigate |
| INFO | 1 | Monitor |

Incident status follows the lifecycle:

`Open → Investigating → Resolved`

## 5. Evidence Acquisition Workflow

Evidence acquisition is coordinated by `EvidenceAcquisitionService`.

The service receives five dependencies: the evidence registry, quarantine registry, custody ledger, acquisition journal and acquisition manifest store. These components must operate against the same evidence vault.

The acquisition process includes:

1. Validate the acquisition request.
2. Calculate the source file's SHA-256 hash.
3. Create the evidence object directory.
4. Copy the source into the evidence vault.
5. Verify source stability and compare integrity hashes.
6. Register acquired evidence and record its custody event, or quarantine an integrity mismatch.
7. Verify the resulting records and persistence state.
8. Record the final acquisition outcome in the journal.

### Acquisition outcomes

Acquisition returns an immutable `EvidenceAcquisitionResult`.

| Outcome | Meaning |
|---|---|
| `ACQUIRED` | Evidence was acquired and the original and stored SHA-256 values match. |
| `QUARANTINED` | An integrity mismatch was detected, and the quarantined evidence was registered and verified. |
| `INCOMPLETE` | The operation did not reach a verified terminal outcome and may require reconciliation. |

An incomplete operation must not be treated as a successful acquisition. Partial progress is preserved and recorded so that uncertain operations are not silently discarded or blindly repeated.

## 6. Evidence Integrity and Chain of Custody

### Integrity verification

`evidence_integrity.py` provides SHA-256 calculation and comparison.

The acquisition workflow uses integrity checks to compare source and stored evidence. A mismatch is handled through the quarantine workflow rather than being treated as a successful acquisition.

SHA-256 comparison provides evidence of whether the compared file contents match. It does not, by itself, establish the authenticity of the original source or prove that the acquisition environment was trustworthy.

### Chain of custody

`EvidenceCustodyLedger` records evidence custody events.

Supported actions include:

- `COLLECTED`
- `TRANSFERRED`
- `ACCESSED`
- `ANALYZED`
- `RETURNED`
- `DISPOSED`

Custody events contain an event ID, evidence ID, timestamp, actor, action and details.

The ledger uses hash-linked records and provides chain verification through `verify_chain()`. Events can be retrieved through `get_events()`.

A hash chain helps detect changes to recorded history. It does not independently authenticate an actor or prevent a sufficiently privileged host administrator from modifying the underlying storage and software.

## 7. Quarantine and Review Lifecycle

Evidence with an integrity mismatch is handled through the quarantine components.

The quarantine registry maintains these statuses:

`PENDING_REVIEW → UNDER_REVIEW → RETAINED`

Supported review actions:

- `START_REVIEW`
- `RETAIN`

Quarantine records preserve information about the original and stored hashes, the quarantined object, the reason for quarantine and the review history.

Quarantine audit events are hash-chained and validated against checkpoint information. Transaction coordination helps manage related quarantine operations and detect inconsistent records.

The current implementation does not provide a `RELEASED` quarantine status or a complete evidence-release workflow.

## 8. Acquisition Journal and Recovery-State Validation

`AcquisitionJournal` maintains an append-only acquisition event history.

The journal records operation progress and validates event sequences and operation-state transitions. It uses:

- JSON Lines event records.
- Event hash chaining.
- Checkpoint validation.
- A derived snapshot.
- Strict JSON validation, including duplicate-key and invalid numeric-constant rejection.
- File locking and atomic checkpoint updates.

The journal supports recording recovery decisions:

- `RESUME`
- `RECONCILE`
- `KEEP_BLOCKED`

These decisions are validated as part of the operation history. A blocked operation cannot simply continue as though it had completed successfully.

**Implementation boundary:** the journal records and validates recovery decisions. A complete service-level recovery mechanism that resumes or reconciles interrupted acquisition operations has not yet been implemented.

## 9. Remote Checkpoint Simulation

`remote_checkpoint.py` contains `RemoteCheckpointSimulator`, a local implementation used to explore checkpoint submission and signed receipt verification.

The simulator includes:

- Submission structure and size validation.
- Sequence-number validation.
- Event-count limits.
- Idempotency and submission consistency checks.
- Public-key retrieval.
- Signed receipt verification using Ed25519.

Current validation limits include:

| Limit | Value |
|---|---:|
| Events per submission | 1,000 |
| Maximum request size | 128 KiB |
| Maximum sequence number | 2⁶⁴ − 1 |

**Important limitation:** this is a local simulator, not an independent remote trust service. It does not provide production cloud storage, independent administrative separation or protection against compromise of the local host.

A future implementation could explore an independently operated checkpoint service as an additional trust boundary.

## 10. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.14.3 | Current development environment |
| pytest 9.2.0 | Automated testing |
| coverage.py 7.17.5 | Test coverage measurement |
| `portalocker` | File locking |
| `cryptography` | Cryptographic operations, including Ed25519 |
| JSON / JSON Lines | Structured persistence and event records |
| Git and GitHub | Version control and project documentation |

Dependencies are listed in `requirements.txt`.

## 11. Installation and Testing

Clone the repository:

```bash
git clone https://github.com/cloudhive03-code/project-Aegis.git
cd project-Aegis
```

Create and activate a virtual environment:

```bash
python -m venv .venv
```

On Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run the automated test suite:

```bash
python -m pytest -q
```

Run coverage:

```bash
python -m coverage run --omit="tests/*" -m pytest -q
python -m coverage report -m
```

### Latest verified test checkpoint

**16 December 2026**

| Metric | Result |
|---|---:|
| Tests passed | 735 |
| Tests skipped | 1 |
| Test failures | 0 |
| Test duration | 31.37 seconds |

These figures represent a local development test run. Coverage percentages are not reported here because a matching current coverage result has not yet been verified.

## 12. Project Structure

```text
Aegis/
├── .gitattributes
├── .gitignore
├── README.md
├── requirements.txt
│
├── acquisition_journal.py
├── acquisition_manifest.py
├── acquisition_transaction.py
├── aegis.py
├── alert.py
├── audit.py
├── custody.py
├── evidence_acquisition.py
├── evidence_integrity.py
├── evidence_paths.py
├── evidence_registry.py
├── evidence_vault.py
├── exceptions.py
├── incident.py
├── incident_id.py
├── log_parser.py
├── main.py
├── models.py
├── notification_retry.py
├── quarantine_audit.py
├── quarantine_registry.py
├── quarantine_transaction.py
├── remote_checkpoint.py
├── repos.py
├── service.py
├── threat.py
│
├── docs/
│
├── reports/
│
└── tests/
    ├── __init__.py
    ├── test_acquisition_journal.py
    ├── test_acquisition_manifest.py
    ├── test_acquisition_transaction.py
    ├── test_aegis.py
    ├── test_aegis_integration.py
    ├── test_alert.py
    ├── test_custody.py
    ├── test_evidence_acquisition.py
    ├── test_evidence_integrity.py
    ├── test_evidence_paths.py
    ├── test_evidence_registry.py
    ├── test_evidence_vault.py
    ├── test_incident.py
    ├── test_incident_id.py
    ├── test_log_parser.py
    ├── test_main.py
    ├── test_notification_retry.py
    ├── test_quarantine_audit.py
    ├── test_quarantine_registry.py
    ├── test_quarantine_transaction.py
    ├── test_remote_checkpoint.py
    ├── test_repos.py
    └── test_threat_intelligence.py
```

The evidence vault is initialized outside the source repository by default, under the user's local application-data directory. Runtime incident data, logs, coverage output and evidence files should not be committed as source code.

## 13. Development Roadmap

### Completed foundations

- Modular incident-management architecture.
- Log parsing and threat-intelligence checks.
- Incident persistence and notification components.
- Evidence vault and metadata registry.
- SHA-256 integrity calculation and comparison.
- Evidence acquisition workflow.
- Hash-chained custody ledger.
- Quarantine registry and audit history.
- Acquisition journal and operation-state validation.
- Local remote-checkpoint simulation.
- Automated tests for the implemented components.

### Current engineering priorities

- Complete final documentation and architecture review.
- Prepare reproducible project demonstrations and screenshots.
- Verify repository contents and release hygiene.
- Publish the completed implementation milestone.

### Future development

- Service-level acquisition recovery and reconciliation.
- A more complete evidence review and release workflow.
- Independently operated remote checkpoint service.
- Expanded detection engineering and event correlation.
- SIEM integration and telemetry ingestion.
- Blue-team monitoring and investigation workflows.
- Controlled purple-team simulations and detection validation.

Future capabilities are roadmap items, not claims about the current implementation.

## 14. Security and Development Principles

Aegis is developed around the following principles:

- Separation of concerns.
- Focused and reusable components.
- Dependency injection where appropriate.
- Explicit input and data validation.
- Secure file handling and persistence.
- Hash-based integrity verification.
- Append-only audit and custody histories.
- Concurrency control and consistency checks.
- Explicit failure handling and incomplete-operation reporting.
- Automated unit and integration testing.
- Clear documentation of limitations and trust boundaries.

## 15. Project Status and Intended Use

**Status: Active development**

Project Aegis is an independent cybersecurity learning and engineering prototype. Its purpose is to demonstrate practical Python development, defensive security concepts, evidence-handling workflows and secure engineering practices.

It is intended for educational, experimental and authorised defensive security use.

It should not be treated as a certified forensic platform or production incident-response system. Its integrity mechanisms, local persistence and checkpoint simulation have defined limitations that must be considered before any operational use.
