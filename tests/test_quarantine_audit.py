
import json

import pytest

from evidence_vault import initialize_evidence_vault
from exceptions import QuarantineRegistryError
from quarantine_audit import JSONQuarantineAuditLedger


@pytest.fixture
def ledger(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    initialize_evidence_vault(vault_path)

    return JSONQuarantineAuditLedger(vault_path)


@pytest.fixture
def record_snapshot():
    return {
        "quarantine_id": "QRT-001",
        "evidence_id": "EVD-001",
        "filename": "suspicious-email.eml",
        "record_hash": "a" * 64,
        "status": "PENDING_REVIEW",
        "review_history": [],
    }


def rewrite_ledger(ledger, events):
    ledger.ledger_path.write_text(
        "".join(
            json.dumps(event) + "\n"
            for event in events
        ),
        encoding="utf-8",
    )


def test_append_registration_event(
    ledger,
    record_snapshot,
):
    event = ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    assert event["sequence"] == 1
    assert event["quarantine_id"] == "QRT-001"
    assert event["action"] == "REGISTERED"
    assert event["record_snapshot"] == record_snapshot
    assert len(event["event_hash"]) == 64


def test_append_events_creates_sequential_hash_chain(
    ledger,
    record_snapshot,
):
    first = ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    second = ledger.append_event(
        quarantine_id="QRT-001",
        action="START_REVIEW",
        record_snapshot=updated_snapshot,
    )

    assert second["sequence"] == first["sequence"] + 1
    assert second["previous_hash"] == first["event_hash"]


def test_load_returns_verified_events(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    events = ledger.load()

    assert len(events) == 1
    assert events[0]["action"] == "REGISTERED"


def test_detects_modified_record_snapshot(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    events = ledger.load()
    events[0]["record_snapshot"]["status"] = "RETAINED"

    rewrite_ledger(ledger, events)

    with pytest.raises(QuarantineRegistryError):
        ledger.load()

@pytest.mark.parametrize(
    "invalid_version",
    [
        True,
        1.0,
        "1",
        2,
    ],
)
def test_rejects_invalid_checkpoint_schema_version_types(
    ledger,
    record_snapshot,
    invalid_version,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    checkpoint = json.loads(
        ledger.checkpoint_path.read_text(encoding="utf-8")
    )

    checkpoint["schema_version"] = invalid_version

    ledger.checkpoint_path.write_text(
        json.dumps(checkpoint),
        encoding="utf-8",
    )

    with pytest.raises(QuarantineRegistryError):
        ledger.load()

def test_detects_deleted_audit_event(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    second = ledger.append_event(
        quarantine_id="QRT-001",
        action="START_REVIEW",
        record_snapshot=updated_snapshot,
    )

    # Remove the first event but retain the second.
    rewrite_ledger(ledger, [second])

    with pytest.raises(QuarantineRegistryError):
        ledger.load()


def test_detects_reordered_audit_events(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    ledger.append_event(
        quarantine_id="QRT-001",
        action="START_REVIEW",
        record_snapshot=updated_snapshot,
    )

    events = ledger.load()
    events.reverse()

    rewrite_ledger(ledger, events)

    with pytest.raises(QuarantineRegistryError):
        ledger.load()


def test_rejects_unknown_audit_action(
    ledger,
    record_snapshot,
):
    with pytest.raises(QuarantineRegistryError):
        ledger.append_event(
            quarantine_id="QRT-001",
            action="DELETE_HISTORY",
            record_snapshot=record_snapshot,
        )

def test_detects_deleted_final_audit_event(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    ledger.append_event(
        quarantine_id="QRT-001",
        action="START_REVIEW",
        record_snapshot=updated_snapshot,
    )

    events = ledger.load()

    # Remove the final event while preserving a valid earlier chain.
    rewrite_ledger(ledger, events[:1])

    with pytest.raises(
        QuarantineRegistryError,
        match="integrity checkpoint",
    ):
        ledger.load()


def test_detects_missing_audit_checkpoint(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    ledger.checkpoint_path.unlink()

    with pytest.raises(
        QuarantineRegistryError,
        match="checkpoint is missing",
    ):
        ledger.load()


def test_detects_modified_checkpoint(
    ledger,
    record_snapshot,
):
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    checkpoint = json.loads(
        ledger.checkpoint_path.read_text(encoding="utf-8")
    )

    checkpoint["event_hash"] = "b" * 64

    ledger.checkpoint_path.write_text(
        json.dumps(checkpoint),
        encoding="utf-8",
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="integrity checkpoint",
    ):
        ledger.load()
@pytest.mark.parametrize(
    "invalid_action",
    [
        None,
        123,
        [],
        {},
    ],
)
def test_rejects_invalid_action_types(
    ledger,
    record_snapshot,
    invalid_action,
):
    with pytest.raises(
        QuarantineRegistryError,
        match="Invalid quarantine audit action",
    ):
        ledger.append_event(
            quarantine_id="QRT-001",
            action=invalid_action,
            record_snapshot=record_snapshot,
        )
def test_checkpoint_write_failure_leaves_ledger_fail_closed(
    ledger,
    record_snapshot,
    monkeypatch,
):
    def fail_replace(source, destination):
        raise OSError("Simulated checkpoint replacement failure.")

    monkeypatch.setattr(
        "quarantine_audit.os.replace",
        fail_replace,
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to persist quarantine audit checkpoint",
    ):
        ledger.append_event(
            quarantine_id="QRT-001",
            action="REGISTERED",
            record_snapshot=record_snapshot,
        )

    # The event was appended, but the checkpoint was not committed.
    assert ledger.ledger_path.exists()
    assert not ledger.checkpoint_path.exists()

    # Temporary checkpoint files should be cleaned up.
    temporary_files = list(
        ledger.checkpoint_path.parent.glob(
            ".quarantine_checkpoint_*.tmp"
        )
    )
    assert temporary_files == []

    # Normal loading must refuse this inconsistent state.
    with pytest.raises(
        QuarantineRegistryError,
        match="checkpoint",
    ):
        ledger.load()

def test_checkpoint_failure_preserves_old_checkpoint_and_fails_closed(
    ledger,
    record_snapshot,
    monkeypatch,
):
    # First event and checkpoint are committed successfully.
    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    original_checkpoint = json.loads(
        ledger.checkpoint_path.read_text(encoding="utf-8")
    )

    def fail_replace(source, destination):
        raise OSError("Simulated checkpoint replacement failure.")

    monkeypatch.setattr(
        "quarantine_audit.os.replace",
        fail_replace,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to persist quarantine audit checkpoint",
    ):
        ledger.append_event(
            quarantine_id="QRT-001",
            action="START_REVIEW",
            record_snapshot=updated_snapshot,
        )

    current_checkpoint = json.loads(
        ledger.checkpoint_path.read_text(encoding="utf-8")
    )
    assert current_checkpoint == original_checkpoint

    assert len(ledger.ledger_path.read_text(
        encoding="utf-8"
    ).splitlines()) == 2

    with pytest.raises(
        QuarantineRegistryError,
        match="checkpoint",
    ):
        ledger.load()


def test_checkpoint_serialization_failure_preserves_old_checkpoint_and_fails_closed(
    ledger,
    record_snapshot,
    monkeypatch,
):
    """A serialization failure must preserve the previous checkpoint."""

    ledger.append_event(
        quarantine_id="QRT-001",
        action="REGISTERED",
        record_snapshot=record_snapshot,
    )

    original_checkpoint = ledger.checkpoint_path.read_bytes()

    def fail_dump(*args, **kwargs):
        raise ValueError("Simulated JSON serialization failure.")

    monkeypatch.setattr(
        "quarantine_audit.json.dump",
        fail_dump,
    )

    updated_snapshot = {
        **record_snapshot,
        "status": "UNDER_REVIEW",
    }

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to persist quarantine audit checkpoint",
    ):
        ledger.append_event(
            quarantine_id="QRT-001",
            action="START_REVIEW",
            record_snapshot=updated_snapshot,
        )

    assert ledger.checkpoint_path.read_bytes() == original_checkpoint

    events = ledger.ledger_path.read_text(
        encoding="utf-8"
    ).splitlines()
    assert len(events) == 2

    temporary_files = list(
        ledger.checkpoint_path.parent.glob(
            ".quarantine_checkpoint_*.tmp"
        )
    )
    assert temporary_files == []

    with pytest.raises(
        QuarantineRegistryError,
        match="checkpoint",
    ):
        ledger.load()


@pytest.mark.parametrize(
    "invalid_json",
    [
        '{"sequence": 1, "sequence": 2}',
        '{"value": NaN}',
        '{"value": Infinity}',
        '{"value": -Infinity}',
    ],
)

def test_rejects_non_strict_json_audit_events(
    ledger,
    invalid_json,
):
    ledger.ledger_path.write_text(
        invalid_json + "\n",
        encoding="utf-8",
    )

    with pytest.raises(QuarantineRegistryError):
        ledger.load()


@pytest.mark.parametrize(
    "invalid_json",
    [
        '{"schema_version": 1, "schema_version": 1, '
        '"sequence": 1, "event_hash": "' + "a" * 64 + '"}',
        '{"schema_version": 1, "sequence": NaN, '
        '"event_hash": "' + "a" * 64 + '"}',
    ],
)
def test_rejects_non_strict_json_audit_checkpoints(
    ledger,
    invalid_json,
):
    ledger.checkpoint_path.write_text(
        invalid_json,
        encoding="utf-8",
    )

    with pytest.raises(QuarantineRegistryError):
        ledger.load()

def test_canonical_serializer_rejects_non_finite_values():
    from quarantine_audit import _serialize_canonical

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to serialize quarantine audit data",
    ):
        _serialize_canonical({"value": float("nan")})