
import pytest

from datetime import datetime, timezone
from uuid import uuid4

from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from evidence_vault import initialize_evidence_vault
from exceptions import QuarantineRegistryError
from quarantine_registry import JSONQuarantineRegistry
import json

def _register_quarantine_record_in_process(
    vault_path: str,
    record: dict,
) -> str:
    """Register one quarantine record in an independent process."""

    registry = JSONQuarantineRegistry(Path(vault_path))
    registry.register(record)

    return record["quarantine_id"]

@pytest.mark.parametrize(
    "invalid_version",
    [
        True,
        2.0,
        "2",
        3,
    ],
)
def test_rejects_invalid_registry_schema_versions(
    registry,
    quarantine_record,
    invalid_version,
):
    registry.register(quarantine_record)

    data = json.loads(
        registry.registry_path.read_text(encoding="utf-8")
    )

    data["schema_version"] = invalid_version

    rewrite_registry_file(registry.registry_path, data)

    with pytest.raises(QuarantineRegistryError):
        registry.load()

@pytest.fixture
def registry(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    initialize_evidence_vault(vault_path)

    return JSONQuarantineRegistry(vault_path)


@pytest.fixture
def quarantine_record():
    quarantine_id = str(uuid4())

    return {
        "quarantine_id": quarantine_id,
        "evidence_id": "EVD-001",
        "filename": "suspicious-email.eml",
        "quarantined_path": (
            f"quarantine/objects/{quarantine_id}/"
            "suspicious-email.eml"
        ),
        "original_sha256": "a" * 64,
        "stored_sha256": "b" * 64,
        "integrity_result": "MISMATCH",
        "reason": "Original and copied fingerprints differ.",
        "quarantined_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "status": "PENDING_REVIEW",
        "review_history": [],
    }

def create_retained_record(registry, quarantine_record):
    """Create a quarantine record with a complete review history."""
    quarantine_id = quarantine_record["quarantine_id"]

    registry.register(quarantine_record)

    registry.append_review_event(
        quarantine_id,
        actor="investigator-001",
        action="START_REVIEW",
        findings="Review started.",
    )

    registry.append_review_event(
        quarantine_id,
        actor="investigator-001",
        action="RETAIN",
        findings="Evidence remains untrusted.",
    )

    return registry.registry_path


def rewrite_registry_file(registry_path, data):
    """Simulate unauthorized modification of persisted registry data."""
    registry_path.write_text(
        json.dumps(data, indent=4),
        encoding="utf-8",
    )

def test_register_quarantine_record(registry, quarantine_record):
    registry.register(quarantine_record)

    result = registry.get_by_id(
        quarantine_record["quarantine_id"]
    )

    assert {
        key: result[key]
        for key in quarantine_record
    } == quarantine_record

    assert "record_hash" in result
    assert len(result["record_hash"]) == 64


def test_register_rejects_duplicate_quarantine_id(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    with pytest.raises(
        QuarantineRegistryError,
        match="already exists",
    ):
        registry.register(quarantine_record)


def test_register_rejects_invalid_sha256(
    registry,
    quarantine_record,
):
    quarantine_record["original_sha256"] = "invalid"

    with pytest.raises(QuarantineRegistryError):
        registry.register(quarantine_record)


def test_register_rejects_non_mismatch_result(
    registry,
    quarantine_record,
):
    quarantine_record["integrity_result"] = "MATCH"

    with pytest.raises(QuarantineRegistryError):
        registry.register(quarantine_record)


def test_register_rejects_unsafe_quarantine_path(
    registry,
    quarantine_record,
):
    quarantine_record["quarantined_path"] = (
        "quarantine/objects/../evidence.eml"
    )

    with pytest.raises(QuarantineRegistryError):
        registry.register(quarantine_record)


def test_register_rejects_unexpected_fields(
    registry,
    quarantine_record,
):
    quarantine_record["trusted"] = True

    with pytest.raises(QuarantineRegistryError):
        registry.register(quarantine_record)


def test_start_review_changes_status_and_records_history(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    registry.append_review_event(
        quarantine_record["quarantine_id"],
        actor="investigator-001",
        action="START_REVIEW",
        findings="Beginning evidence examination.",
    )

    result = registry.get_by_id(
        quarantine_record["quarantine_id"]
    )

    assert result["status"] == "UNDER_REVIEW"
    assert len(result["review_history"]) == 1
    assert result["review_history"][0]["action"] == "START_REVIEW"


def test_retain_requires_review_to_start(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    with pytest.raises(
        QuarantineRegistryError,
        match="must start",
    ):
        registry.append_review_event(
            quarantine_record["quarantine_id"],
            actor="investigator-001",
            action="RETAIN",
            findings="Evidence cannot be trusted.",
        )


def test_retain_preserves_original_fingerprints(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    original_hash = quarantine_record["original_sha256"]
    stored_hash = quarantine_record["stored_sha256"]

    registry.append_review_event(
        quarantine_record["quarantine_id"],
        actor="investigator-001",
        action="START_REVIEW",
        findings="Review started.",
    )

    registry.append_review_event(
        quarantine_record["quarantine_id"],
        actor="investigator-001",
        action="RETAIN",
        findings="Trust could not be established.",
    )

    result = registry.get_by_id(
        quarantine_record["quarantine_id"]
    )

    assert result["status"] == "RETAINED"
    assert result["integrity_result"] == "MISMATCH"
    assert result["original_sha256"] == original_hash
    assert result["stored_sha256"] == stored_hash
    assert len(result["review_history"]) == 2


def test_cannot_start_review_twice(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    registry.append_review_event(
        quarantine_record["quarantine_id"],
        actor="investigator-001",
        action="START_REVIEW",
        findings="Review started.",
    )

    with pytest.raises(QuarantineRegistryError):
        registry.append_review_event(
            quarantine_record["quarantine_id"],
            actor="investigator-001",
            action="START_REVIEW",
            findings="Trying to start again.",
        )


def test_cannot_review_unknown_quarantine_id(registry):
    with pytest.raises(
        QuarantineRegistryError,
        match="not found",
    ):
        registry.append_review_event(
            "UNKNOWN-ID",
            actor="investigator-001",
            action="START_REVIEW",
            findings="Review started.",
        )

def test_detects_modified_original_fingerprint(
    registry,
    quarantine_record,
):
    registry.register(quarantine_record)

    data = json.loads(
        registry.registry_path.read_text(encoding="utf-8")
    )

    data["records"][0]["original_sha256"] = "c" * 64

    rewrite_registry_file(registry.registry_path, data)

    with pytest.raises(
        QuarantineRegistryError,
        match="record fingerprint mismatch",
    ):
        registry.list_all()


def test_detects_modified_review_findings(
    registry,
    quarantine_record,
):
    registry_path = create_retained_record(
        registry,
        quarantine_record,
    )

    data = json.loads(
        registry_path.read_text(encoding="utf-8")
    )

    data["records"][0]["review_history"][0]["findings"] = (
        "Evidence was declared trustworthy."
    )

    rewrite_registry_file(registry_path, data)

    with pytest.raises(
        QuarantineRegistryError,
        match="Review event fingerprint mismatch",
    ):
        registry.list_all()


def test_detects_deleted_review_event(
    registry,
    quarantine_record,
):
    registry_path = create_retained_record(
        registry,
        quarantine_record,
    )

    data = json.loads(
        registry_path.read_text(encoding="utf-8")
    )

    data["records"][0]["review_history"].pop(0)

    rewrite_registry_file(registry_path, data)

    with pytest.raises(QuarantineRegistryError):
        registry.list_all()


def test_detects_reordered_review_events(
    registry,
    quarantine_record,
):
    registry_path = create_retained_record(
        registry,
        quarantine_record,
    )

    data = json.loads(
        registry_path.read_text(encoding="utf-8")
    )

    data["records"][0]["review_history"].reverse()

    rewrite_registry_file(registry_path, data)

    with pytest.raises(QuarantineRegistryError):
        registry.list_all()


def test_detects_modified_previous_event_hash(
    registry,
    quarantine_record,
):
    registry_path = create_retained_record(
        registry,
        quarantine_record,
    )

    data = json.loads(
        registry_path.read_text(encoding="utf-8")
    )

    data["records"][0]["review_history"][1]["previous_hash"] = (
        "c" * 64
    )

    rewrite_registry_file(registry_path, data)

    with pytest.raises(QuarantineRegistryError):
        registry.list_all()


def test_detects_complete_review_history_rollback(
    registry,
    quarantine_record,
):
    registry_path = create_retained_record(
        registry,
        quarantine_record,
    )

    data = json.loads(
        registry_path.read_text(encoding="utf-8")
    )

    # Simulate an attacker attempting to erase the review history.
    data["records"][0]["review_history"] = []
    data["records"][0]["status"] = "PENDING_REVIEW"

    rewrite_registry_file(registry_path, data)

    with pytest.raises(QuarantineRegistryError):
        registry.list_all()

def test_register_fails_closed_when_registry_write_fails(
    registry,
    quarantine_record,
    monkeypatch,
):
    """Detect an audit event without its registry projection."""

    def fail_registry_write(records):
        raise QuarantineRegistryError(
            "Simulated registry persistence failure."
        )

    monkeypatch.setattr(
        registry,
        "_write_records",
        fail_registry_write,
    )

    # Registration must fail after the audit event is appended.
    with pytest.raises(
        QuarantineRegistryError,
        match="Simulated registry persistence failure",
    ):
        registry.register(quarantine_record)

    # The audit event must still exist.
    audit_events = registry.audit_ledger.load()

    assert len(audit_events) == 1
    assert audit_events[0]["action"] == "REGISTERED"
    assert (
        audit_events[0]["quarantine_id"]
        == quarantine_record["quarantine_id"]
    )

    # The registry must reject the inconsistent state.
    with pytest.raises(QuarantineRegistryError):
        registry.load()

def test_detects_modified_record_with_recalculated_fingerprint(
    registry,
    quarantine_record,
):
    """Audit history must detect changes even with a valid new fingerprint."""
    from quarantine_registry import _calculate_record_hash

    registry.register(quarantine_record)

    data = json.loads(
        registry.registry_path.read_text(encoding="utf-8")
    )

    # Modify immutable metadata.
    data["records"][0]["original_sha256"] = "c" * 64

    # Recalculate the fingerprint to bypass the ordinary hash check.
    data["records"][0]["record_hash"] = (
        _calculate_record_hash(data["records"][0])
    )

    rewrite_registry_file(registry.registry_path, data)

    # The audit snapshot must expose the unauthorized modification.
    with pytest.raises(QuarantineRegistryError):
        registry.load()


def test_concurrent_quarantine_registration(
    registry,
    quarantine_record,
):
    """Verify concurrent registrations preserve audit consistency."""

    registration_count = 10
    records = []

    for index in range(registration_count):
        record = dict(quarantine_record)
        quarantine_id = str(uuid4())

        record["quarantine_id"] = quarantine_id
        record["evidence_id"] = f"EVD-{index + 1:03d}"
        record["filename"] = f"suspicious-{index + 1}.eml"
        record["quarantined_path"] = (
            f"quarantine/objects/{quarantine_id}/"
            f"suspicious-{index + 1}.eml"
        )

        records.append(record)

    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(registry.register, records))

    assert len(results) == registration_count

    stored_records = registry.load()

    stored_ids = {
        record["quarantine_id"]
        for record in stored_records
    }

    expected_ids = {
        record["quarantine_id"]
        for record in records
    }

    assert len(stored_records) == registration_count
    assert stored_ids == expected_ids

    audit_events = registry.audit_ledger.load()

    assert len(audit_events) == registration_count
    assert {
        event["quarantine_id"]
        for event in audit_events
    } == expected_ids

    assert all(
        event["action"] == "REGISTERED"
        for event in audit_events
    )

    assert [
        event["sequence"]
        for event in audit_events
    ] == list(range(1, registration_count + 1))


def test_concurrent_quarantine_reviews(
    registry,
    quarantine_record,
):
    """Verify concurrent reviews preserve lifecycle and audit consistency."""

    records = []

    for index in range(2):
        record = dict(quarantine_record)
        quarantine_id = str(uuid4())

        record["quarantine_id"] = quarantine_id
        record["evidence_id"] = f"EVD-REVIEW-{index + 1}"
        record["filename"] = f"review-{index + 1}.eml"
        record["quarantined_path"] = (
            f"quarantine/objects/{quarantine_id}/"
            f"review-{index + 1}.eml"
        )

        registry.register(record)
        records.append(record)

    def start_review(record):
        return registry.append_review_event(
            record["quarantine_id"],
            actor=f"investigator-{record['evidence_id']}",
            action="START_REVIEW",
            findings="Concurrent review started.",
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(start_review, records))

    assert len(results) == 2

    # Both records must have entered the correct lifecycle state.
    for record in records:
        stored = registry.get_by_id(record["quarantine_id"])

        assert stored["status"] == "UNDER_REVIEW"
        assert len(stored["review_history"]) == 1
        assert stored["review_history"][0]["action"] == "START_REVIEW"

    # Two registrations and two review events must be preserved.
    audit_events = registry.audit_ledger.load()

    assert len(audit_events) == 4

    assert [
        event["sequence"]
        for event in audit_events
    ] == [1, 2, 3, 4]

    assert sum(
        event["action"] == "REGISTERED"
        for event in audit_events
    ) == 2

    assert sum(
        event["action"] == "START_REVIEW"
        for event in audit_events
    ) == 2

    # Final registry and audit snapshots must agree.
    assert len(registry.load()) == 2


def test_concurrent_quarantine_registration_across_processes(
    registry,
    quarantine_record,
):
    """Verify separate processes safely register into one shared vault."""

    registration_count = 4
    records = []

    for index in range(registration_count):
        record = dict(quarantine_record)
        quarantine_id = str(uuid4())

        record["quarantine_id"] = quarantine_id
        record["evidence_id"] = f"EVD-PROCESS-{index + 1}"
        record["filename"] = f"process-{index + 1}.eml"
        record["quarantined_path"] = (
            f"quarantine/objects/{quarantine_id}/"
            f"process-{index + 1}.eml"
        )

        records.append(record)

    vault_path = str(registry.vault_path)

    with ProcessPoolExecutor(max_workers=4) as executor:
        results = list(
            executor.map(
                _register_quarantine_record_in_process,
                [vault_path] * registration_count,
                records,
                timeout=30,
            )
        )

    expected_ids = {
        record["quarantine_id"]
        for record in records
    }

    assert set(results) == expected_ids

    stored_records = registry.load()

    assert len(stored_records) == registration_count
    assert {
        record["quarantine_id"]
        for record in stored_records
    } == expected_ids

    audit_events = registry.audit_ledger.load()

    assert len(audit_events) == registration_count

    assert {
        event["quarantine_id"]
        for event in audit_events
    } == expected_ids

    assert [
        event["sequence"]
        for event in audit_events
    ] == list(range(1, registration_count + 1))

    assert all(
        event["action"] == "REGISTERED"
        for event in audit_events
    )


def test_registry_replace_failure_preserves_previous_file(
    registry,
    quarantine_record,
    monkeypatch,
):
    """A failed atomic replacement must preserve the old registry."""

    import os

    registry.register(quarantine_record)

    original_contents = registry.registry_path.read_bytes()
    original_reason = quarantine_record["reason"]

    records = registry.load()
    records[0]["reason"] = "Changed content for replacement test."

    real_replace = os.replace

    def fail_registry_replace(source, destination):
        if Path(destination) == registry.registry_path:
            raise OSError("Simulated registry replacement failure.")

        return real_replace(source, destination)

    monkeypatch.setattr(
        "quarantine_registry.os.replace",
        fail_registry_replace,
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to write quarantine registry",
    ):
        registry._write_records(records)

    assert registry.registry_path.read_bytes() == original_contents

    temporary_files = list(
        registry.registry_path.parent.glob(
            ".quarantine_registry_*.tmp"
        )
    )
    assert temporary_files == []

    loaded_records = registry.load()
    assert loaded_records[0]["reason"] == original_reason


def test_registry_serialization_failure_preserves_previous_file(
    registry,
    quarantine_record,
    monkeypatch,
):
    """A serialization failure must preserve the previous registry."""

    registry.register(quarantine_record)

    original_contents = registry.registry_path.read_bytes()

    records = registry.load()
    records[0]["reason"] = "Changed content for serialization test."

    def fail_dump(*args, **kwargs):
        raise ValueError("Simulated JSON serialization failure.")

    monkeypatch.setattr(
        "quarantine_registry.json.dump",
        fail_dump,
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to write quarantine registry",
    ):
        registry._write_records(records)

    assert registry.registry_path.read_bytes() == original_contents

    temporary_files = list(
        registry.registry_path.parent.glob(
            ".quarantine_registry_*.tmp"
        )
    )
    assert temporary_files == []

    assert registry.load()[0]["reason"] == quarantine_record["reason"]



def test_review_transition_fails_closed_when_registry_replace_fails(
    registry,
    quarantine_record,
    monkeypatch,
):
    """A failed review projection must leave a detectable inconsistency."""

    import os

    registry.register(quarantine_record)

    original_contents = registry.registry_path.read_bytes()
    real_replace = os.replace

    def fail_registry_replace(source, destination):
        if Path(destination) == registry.registry_path:
            raise OSError("Simulated registry replacement failure.")

        # Allow audit checkpoint replacement to succeed.
        return real_replace(source, destination)

    monkeypatch.setattr(
        "quarantine_registry.os.replace",
        fail_registry_replace,
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to write quarantine registry",
    ):
        registry.append_review_event(
            quarantine_record["quarantine_id"],
            actor="investigator-001",
            action="START_REVIEW",
            findings="Testing failed registry persistence.",
        )

    # The registry projection must remain unchanged.
    assert registry.registry_path.read_bytes() == original_contents

    # The audit event and its checkpoint should remain readable.
    audit_events = registry.audit_ledger.load()

    assert len(audit_events) == 2
    assert audit_events[-1]["action"] == "START_REVIEW"

    # The failed write must not leave temporary files behind.
    temporary_files = list(
        registry.registry_path.parent.glob(
            ".quarantine_registry_*.tmp"
        )
    )
    assert temporary_files == []

    # Registry and audit history disagree, so normal loading must fail.
    with pytest.raises(QuarantineRegistryError):
        registry.load()

@pytest.mark.parametrize(
    "invalid_json",
    [
        '{"schema_version": 2, "schema_version": 2, '
        '"records": []}',
        '{"schema_version": 2, "records": [], '
        '"unexpected": NaN}',
        '{"schema_version": 2, "records": Infinity}',
    ],
)
def test_rejects_non_strict_json_registry(
    registry,
    invalid_json,
):
    registry.registry_path.write_text(
        invalid_json,
        encoding="utf-8",
    )

    with pytest.raises(QuarantineRegistryError):
        registry.load()

def test_canonical_serializer_rejects_non_finite_values():
    from quarantine_registry import _serialize_canonical

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to serialize quarantine data",
    ):
        _serialize_canonical({"value": float("inf")})
