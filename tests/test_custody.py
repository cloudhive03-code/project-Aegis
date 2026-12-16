import json
import pytest
from custody import _calculate_event_hash
from custody import CustodyAction
from custody import _serialize_custody_event
from custody import HASH_PATTERN
from custody import LEDGER_RECORD_FIELDS
from custody import _event_from_record

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone, timedelta
from uuid import uuid4
from evidence_registry import JSONEvidenceRegistry
from evidence_vault import initialize_evidence_vault
from custody import EvidenceCustodyLedger
from exceptions import (
    EvidenceCustodyError,
    EvidenceRegistryError,
)
from custody import _validate_custody_event
from custody import CustodyEvent

import portalocker

def make_custody_event():
    return CustodyEvent(
        event_id=uuid4(),
        evidence_id="EVD-001",
        timestamp=datetime.now(timezone.utc),
        actor="Investigator",
        action=CustodyAction.COLLECTED,
        details="Evidence received for investigation"
    )


def test_custody_event_creation():
    event = make_custody_event()

    assert event.evidence_id == "EVD-001"
    assert event.actor == "Investigator"
    assert event.action == CustodyAction.COLLECTED


def test_custody_event_is_immutable():
    event = make_custody_event()

    with pytest.raises(FrozenInstanceError):
        event.actor = "Another Investigator"


@pytest.mark.parametrize(
    "action",
    [
        "COLLECTED",
        "TRANSFERRED",
        "ACCESSED",
        "ANALYZED",
        "RETURNED",
        "DISPOSED",
    ],
)
def test_custody_action_values(action):
    assert CustodyAction(action).value == action


def test_custody_action_rejects_unsupported_value():
    with pytest.raises(ValueError):
        CustodyAction("MODIFIED")

def test_valid_custody_event_passes_validation():
    event = make_custody_event()

    _validate_custody_event(event)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("evidence_id", ""),
        ("actor", ""),
        ("details", ""),
        ("action", "INVALID"),
        ("timestamp", datetime.now()),
        (
            "timestamp",
            datetime.now(timezone(timedelta(hours=1))),
        ),
        ("event_id", "not-a-uuid"),
        ("timestamp", "not-a-datetime"),
    ],
)
def test_invalid_custody_event_is_rejected(field, value):
    event = make_custody_event()
    invalid_event = replace(event, **{field: value})

    with pytest.raises(EvidenceCustodyError):
        _validate_custody_event(invalid_event)

@pytest.mark.parametrize(
    "record",
    [
        {},
        {
            "event_id": "invalid-uuid",
            "evidence_id": "EVD-001",
            "timestamp": "2026-11-29T12:00:00+00:00",
            "actor": "Investigator",
            "action": "COLLECTED",
            "details": "Evidence received",
        },
        {
            "event_id": str(uuid4()),
            "evidence_id": "EVD-001",
            "timestamp": "invalid-timestamp",
            "actor": "Investigator",
            "action": "COLLECTED",
            "details": "Evidence received",
        },
    ],
)
def test_event_from_invalid_record_raises_custody_error(record):
    with pytest.raises(
        EvidenceCustodyError,
        match="Invalid custody event data",
    ):
        _event_from_record(record)

def test_validator_rejects_non_custody_event():
    with pytest.raises(EvidenceCustodyError):
        _validate_custody_event({"evidence_id": "EVD-001"})

@pytest.fixture
def registry(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    initialize_evidence_vault(vault_path)

    return JSONEvidenceRegistry(vault_path=vault_path)

def test_ledger_initializes_paths(registry):
    ledger = EvidenceCustodyLedger(registry)

    assert ledger.vault_path == registry.vault_path
    assert ledger.custody_path == registry.vault_path / "custody"

    assert ledger.ledger_path == (
        ledger.custody_path / "custody_ledger.jsonl"
    )

    assert ledger.lock_path == (
        ledger.custody_path / "custody_ledger.jsonl.lock"
    )


def test_ledger_does_not_create_missing_directories(tmp_path):
    vault_path = tmp_path / "missing-vault"
    vault_path.mkdir()

    with pytest.raises(EvidenceRegistryError):
        JSONEvidenceRegistry(vault_path=vault_path)


def test_ledger_rejects_invalid_registry():
    with pytest.raises(EvidenceCustodyError):
        EvidenceCustodyLedger("not a registry")

def test_ledger_rejects_missing_custody_directory(
    registry,
    tmp_path,
):
    custody_path = registry.vault_path / "custody"

    custody_path.rmdir()

    with pytest.raises(
        EvidenceCustodyError,
        match="custody directory does not exist",
    ):
        EvidenceCustodyLedger(registry)

    assert not custody_path.exists()

def test_custody_event_serializes_deterministically():
    event = make_custody_event()

    first = _serialize_custody_event(event)
    second = _serialize_custody_event(event)

    assert first == second


def test_custody_event_serialization_uses_expected_fields():
    event = make_custody_event()

    serialized = _serialize_custody_event(event)
    data = json.loads(serialized)

    assert data["event_id"] == str(event.event_id)
    assert data["evidence_id"] == event.evidence_id
    assert data["timestamp"] == event.timestamp.isoformat()
    assert data["action"] == "COLLECTED"
    assert "event_hash" not in data
    assert "previous_hash" not in data

def test_event_hash_is_deterministic():
    event = make_custody_event()

    first_hash = _calculate_event_hash(event, None)
    second_hash = _calculate_event_hash(event, None)

    assert first_hash == second_hash
    assert len(first_hash) == 64


def test_event_hash_changes_when_previous_hash_changes():
    event = make_custody_event()

    first_hash = "a" * 64
    second_hash = "b" * 64

    result_one = _calculate_event_hash(event, first_hash)
    result_two = _calculate_event_hash(event, second_hash)

    assert result_one != result_two


@pytest.mark.parametrize(
    "previous_hash",
    [
        "",
        "invalid",
        "A" * 64,
        "g" * 64,
        123,
    ],
)
def test_event_hash_rejects_invalid_previous_hash(
    previous_hash,
):
    event = make_custody_event()

    with pytest.raises(
        EvidenceCustodyError,
        match="Previous hash must be a valid SHA-256 digest",
    ):
        _calculate_event_hash(event, previous_hash)

def test_build_record_creates_first_ledger_record(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    record = ledger._build_record(event, None)

    assert record["event_id"] == str(event.event_id)
    assert record["evidence_id"] == event.evidence_id
    assert record["previous_hash"] is None
    assert HASH_PATTERN.fullmatch(record["event_hash"])


def test_build_record_links_previous_hash(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()
    previous_hash = "a" * 64

    record = ledger._build_record(event, previous_hash)

    assert record["previous_hash"] == previous_hash
    assert record["event_hash"] != previous_hash

def test_build_record_contains_exactly_required_fields(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    record = ledger._build_record(event, None)

    assert set(record) == LEDGER_RECORD_FIELDS


def test_build_record_contains_valid_hashes(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    record = ledger._build_record(event, None)

    assert record["previous_hash"] is None
    assert HASH_PATTERN.fullmatch(record["event_hash"])


def test_build_record_preserves_event_details(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    record = ledger._build_record(event, None)

    assert record["event_id"] == str(event.event_id)
    assert record["evidence_id"] == event.evidence_id
    assert record["actor"] == event.actor
    assert record["action"] == event.action.value
    assert record["details"] == event.details

def test_read_records_returns_empty_list_when_ledger_missing(registry):
    ledger = EvidenceCustodyLedger(registry)

    assert ledger._read_records() == []

def test_read_records_wraps_os_error(registry, monkeypatch):
    ledger = EvidenceCustodyLedger(registry)
    ledger.ledger_path.touch()

    original_open = type(ledger.ledger_path).open

    def fail_ledger_read(path, mode="r", *args, **kwargs):
        if path == ledger.ledger_path and mode == "r":
            raise OSError("Simulated ledger read failure")

        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(
        type(ledger.ledger_path),
        "open",
        fail_ledger_read,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not read custody ledger",
    ):
        ledger._read_records()

def test_read_records_reads_valid_jsonl_records(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()
    record = ledger._build_record(event, None)

    with ledger.ledger_path.open(
        "w",
        encoding="utf-8",
    ) as ledger_file:
        ledger_file.write(json.dumps(record) + "\n")

    records = ledger._read_records()

    assert len(records) == 1
    assert records[0] == record


@pytest.mark.parametrize(
    "content",
    [
        "{invalid json}\n",
        "[]\n",
        '"not an object"\n',
        "\n",
    ],
)
def test_read_records_rejects_invalid_ledger_content(
    registry,
    content,
):
    ledger = EvidenceCustodyLedger(registry)

    ledger.ledger_path.write_text(
        content,
        encoding="utf-8",
    )

    with pytest.raises(EvidenceCustodyError):
        ledger._read_records()


def test_read_records_rejects_missing_record_fields(registry):
    ledger = EvidenceCustodyLedger(registry)

    ledger.ledger_path.write_text(
        json.dumps({"event_id": "invalid"}) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Invalid custody ledger record fields",
    ):
        ledger._read_records()

def test_verify_chain_rejects_invalid_event_hash(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    record = ledger._build_record(event, None)
    record["event_hash"] = "invalid-hash"

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Invalid event hash",
    ):
        ledger.verify_chain()

def test_verify_chain_accepts_empty_ledger(registry):
    ledger = EvidenceCustodyLedger(registry)

    assert ledger.verify_chain() is True


def test_verify_chain_accepts_valid_record(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()
    record = ledger._build_record(event, None)

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    assert ledger.verify_chain() is True


def test_verify_chain_rejects_modified_event(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()
    record = ledger._build_record(event, None)

    record["details"] = "Modified evidence history"

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="event hash mismatch",
    ):
        ledger.verify_chain()


def test_verify_chain_rejects_invalid_first_previous_hash(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()
    record = ledger._build_record(event, None)

    record["previous_hash"] = "a" * 64

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="chain link mismatch",
    ):
        ledger.verify_chain()

def register_test_evidence(registry):
    registry.register({
        "evidence_id": "EVD-001",
        "filename": "test-evidence.txt",
        "stored_path": "objects/EVD-001/test-evidence.txt",
        "sha256": "a" * 64,
        "collected_at": "2026-11-29T12:00:00+00:00",
        "source": "Custody tests",
        "collected_by": "Investigator",
        "description": "Test evidence record",
    })

def test_record_event_appends_valid_event(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    ledger.record_event(event)

    assert len(ledger._read_records()) == 1
    assert ledger.verify_chain() is True


def test_record_event_rejects_unregistered_evidence(registry):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    with pytest.raises(
        EvidenceCustodyError,
        match="Evidence ID is not registered",
    ):
        ledger.record_event(event)

    assert not ledger.ledger_path.exists()


def test_record_event_appends_chained_events(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    first_event = make_custody_event()
    second_event = make_custody_event()

    ledger.record_event(first_event)
    ledger.record_event(second_event)

    records = ledger._read_records()

    assert len(records) == 2
    assert records[0]["previous_hash"] is None
    assert records[1]["previous_hash"] == records[0]["event_hash"]
    assert ledger.verify_chain() is True

def test_record_event_rejects_duplicate_event_id(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    ledger.record_event(event)

    with pytest.raises(
        EvidenceCustodyError,
        match="Custody event ID already exists",
    ):
        ledger.record_event(event)

    records = ledger._read_records()

    assert len(records) == 1
    assert records[0]["event_id"] == str(event.event_id)
    assert ledger.verify_chain() is True

def test_record_event_wraps_write_os_error(registry, monkeypatch):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    original_open = type(ledger.ledger_path).open

    def fail_ledger_write(path, mode="r", *args, **kwargs):
        if path == ledger.ledger_path and mode == "a":
            raise OSError("Simulated ledger write failure")

        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(
        type(ledger.ledger_path),
        "open",
        fail_ledger_write,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not write custody ledger",
    ):
        ledger.record_event(event)

    assert not ledger.ledger_path.exists()

def test_record_event_wraps_lock_exception(registry, monkeypatch):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    def fail_lock(*args, **kwargs):
        raise portalocker.exceptions.LockException(
            "Simulated lock failure"
        )

    monkeypatch.setattr(
        "custody.portalocker.Lock",
        fail_lock,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not acquire custody ledger lock",
    ):
        ledger.record_event(event)

    assert not ledger.ledger_path.exists()

def test_record_event_rejects_tampered_ledger(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    first_event = make_custody_event()
    ledger.record_event(first_event)

    # Read and deliberately alter the existing ledger record.
    record = json.loads(
        ledger.ledger_path.read_text(encoding="utf-8")
    )

    record["details"] = "Tampered custody record"

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    second_event = make_custody_event()

    with pytest.raises(
        EvidenceCustodyError,
        match="hash mismatch",
    ):
        ledger.record_event(second_event)

    # The failed operation must not append another event.
    records = ledger._read_records()
    assert len(records) == 1

def test_record_event_rejects_registry_failure(registry, monkeypatch):
    ledger = EvidenceCustodyLedger(registry)
    event = make_custody_event()

    def fail_lookup(evidence_id):
        raise EvidenceRegistryError(
            "Registry is unavailable"
        )

    monkeypatch.setattr(
        registry,
        "get_by_id",
        fail_lookup,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not verify evidence registration",
    ):
        ledger.record_event(event)

    assert not ledger.ledger_path.exists()

@pytest.mark.parametrize(
    "evidence_id",
    [
        "",
        "   ",
        123,
        None,
    ],
)
def test_get_events_rejects_invalid_evidence_id(
    registry,
    evidence_id,
):
    ledger = EvidenceCustodyLedger(registry)

    if evidence_id is None:
        # None means return all events, so it is valid.
        assert ledger.get_events(None) == []
        return

    with pytest.raises(
        EvidenceCustodyError,
        match="Evidence ID must be a non-empty string",
    ):
        ledger.get_events(evidence_id)
def test_get_events_returns_all_verified_events(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    first_event = make_custody_event()
    second_event = make_custody_event()

    ledger.record_event(first_event)
    ledger.record_event(second_event)

    events = ledger.get_events()

    assert events == [first_event, second_event]


def test_get_events_filters_by_evidence_id(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    event = make_custody_event()

    ledger.record_event(event)

    events = ledger.get_events("EVD-001")

    assert events == [event]
    assert ledger.get_events("EVD-999") == []


def test_get_events_rejects_tampered_ledger(registry):
    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    event = make_custody_event()
    ledger.record_event(event)

    record = json.loads(
        ledger.ledger_path.read_text(encoding="utf-8")
    )

    record["details"] = "Tampered record"

    ledger.ledger_path.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="hash mismatch",
    ):
        ledger.get_events()

def test_serialize_custody_event_wraps_serialization_error(monkeypatch):
    event = make_custody_event()

    def fail_serialization(*args, **kwargs):
        raise TypeError("Simulated serialization failure")

    monkeypatch.setattr(
        "custody.json.dumps",
        fail_serialization,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not serialize custody event",
    ):
        _serialize_custody_event(event)

@pytest.mark.parametrize(
    "read_operation",
    ["verify_chain", "get_events"],
)
def test_read_operations_wrap_lock_exception(
    registry,
    monkeypatch,
    read_operation,
):
    ledger = EvidenceCustodyLedger(registry)

    def fail_lock(*args, **kwargs):
        raise portalocker.exceptions.LockException(
            "Simulated read lock failure"
        )

    monkeypatch.setattr(
        "custody.portalocker.Lock",
        fail_lock,
    )

    with pytest.raises(
        EvidenceCustodyError,
        match="Could not acquire custody ledger lock",
    ):
        getattr(ledger, read_operation)()


def test_concurrent_custody_reads_and_writes(registry):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from time import sleep

    register_test_evidence(registry)

    ledger = EvidenceCustodyLedger(registry)

    writer_count = 20
    reader_count = 3
    start_barrier = Barrier(reader_count + 1)

    def write_events():
        start_barrier.wait()

        for _ in range(writer_count):
            ledger.record_event(make_custody_event())
            sleep(0.001)

    def read_events():
        start_barrier.wait()

        previous_count = 0

        for _ in range(40):
            events = ledger.get_events()

            assert previous_count <= len(events)
            assert len(events) <= writer_count
            assert ledger.verify_chain() is True

            previous_count = len(events)

        return previous_count

    with ThreadPoolExecutor(
        max_workers=reader_count + 1
    ) as executor:
        writer = executor.submit(write_events)

        readers = [
            executor.submit(read_events)
            for _ in range(reader_count)
        ]

        writer.result()

        for reader in readers:
            assert reader.result() <= writer_count

    final_events = ledger.get_events()

    assert len(final_events) == writer_count
    assert len({event.event_id for event in final_events}) == writer_count
    assert ledger.verify_chain() is True
