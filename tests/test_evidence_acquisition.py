
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from acquisition_journal import AcquisitionJournal
from acquisition_manifest import AcquisitionManifestStore
from custody import EvidenceCustodyLedger
from custody import CustodyAction
from evidence_registry import JSONEvidenceRegistry
from evidence_vault import initialize_evidence_vault

from exceptions import (
    AcquisitionJournalError,
    EvidenceAcquisitionError,
    EvidenceIntegrityError,
    QuarantineRegistryError,
    EvidenceCustodyError,
)

from quarantine_registry import JSONQuarantineRegistry
from evidence_acquisition import (
    AcquisitionOutcome,
    EvidenceAcquisitionResult,
    EvidenceAcquisitionService,
    EvidenceRegistryError,
)


def make_result(
    outcome=AcquisitionOutcome.ACQUIRED,
    **overrides,
):
    values = {
        "outcome": outcome,
        "original_path": Path("source.txt"),
        "stored_path": Path("vault/objects/EVD-001/source.txt"),
        "evidence_id": "EVD-001",
        "quarantine_id": None,
        "original_sha256": "a" * 64,
        "stored_sha256": "a" * 64,
        "stage": "COMPLETE",
        "message": "Evidence acquired successfully.",
    }
    values.update(overrides)
    return EvidenceAcquisitionResult(**values)

def make_acquisition_components(vault_path):
    initialize_evidence_vault(vault_path)

    evidence_registry = JSONEvidenceRegistry(vault_path)
    quarantine_registry = JSONQuarantineRegistry(vault_path)
    custody_ledger = EvidenceCustodyLedger(evidence_registry)
    acquisition_journal = AcquisitionJournal(vault_path)
    acquisition_manifest_store = AcquisitionManifestStore(vault_path)

    return (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

@pytest.mark.parametrize(
    "outcome",
    [
        "ACQUIRED",
        "QUARANTINED",
        "INCOMPLETE",
    ],
)
def test_acquisition_outcome_values(outcome):
    assert AcquisitionOutcome(outcome).value == outcome


def test_acquisition_outcome_rejects_unsupported_value():
    with pytest.raises(ValueError):
        AcquisitionOutcome("UNKNOWN")


def test_acquired_result_is_immutable():
    result = make_result()

    with pytest.raises(FrozenInstanceError):
        result.message = "Changed"


def test_valid_acquired_result():
    result = make_result()

    assert result.outcome == AcquisitionOutcome.ACQUIRED
    assert result.evidence_id == "EVD-001"
    assert result.original_sha256 == result.stored_sha256


def test_valid_quarantined_result():
    result = make_result(
        outcome=AcquisitionOutcome.QUARANTINED,
        evidence_id="EVD-001",
        quarantine_id=uuid4(),
        stored_path=Path("vault/quarantine/objects/Q-001/source.txt"),
        stored_sha256="b" * 64,
        message="Integrity mismatch. Copy quarantined.",
    )

    assert result.outcome == AcquisitionOutcome.QUARANTINED
    assert result.quarantine_id is not None
    assert result.original_sha256 != result.stored_sha256


def test_valid_incomplete_result():
    result = make_result(
        outcome=AcquisitionOutcome.INCOMPLETE,
        stored_sha256=None,
        message="Custody recording failed.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stored_path is not None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("outcome", "ACQUIRED"),
        ("original_path", "source.txt"),
        ("stored_path", "vault/file.txt"),
        ("evidence_id", 123),
        ("quarantine_id", "not-a-uuid"),
        ("original_sha256", "invalid"),
        ("stored_sha256", "invalid"),
        ("stage", ""),
        ("message", ""),
    ],
)
def test_invalid_result_fields_are_rejected(field, value):
    from dataclasses import replace

    result = make_result()

    with pytest.raises((TypeError, ValueError)):
        replace(result, **{field: value})


def test_acquired_result_requires_evidence_id():
    with pytest.raises(ValueError):
        make_result(evidence_id=None)


def test_acquired_result_requires_stored_path():
    with pytest.raises(ValueError):
        make_result(stored_path=None)


def test_acquired_result_requires_matching_hashes():
    with pytest.raises(ValueError):
        make_result(stored_sha256="b" * 64)


def test_quarantined_result_requires_quarantine_id():
    with pytest.raises(ValueError):
        make_result(
            outcome=AcquisitionOutcome.QUARANTINED,
            evidence_id="EVD-001",
            quarantine_id=None,
            stored_sha256="b" * 64,
        )


def test_quarantined_result_requires_different_hashes():
    with pytest.raises(ValueError):
        make_result(
            outcome=AcquisitionOutcome.QUARANTINED,
            evidence_id=None,
            quarantine_id=uuid4(),
        )
def test_service_rejects_invalid_acquisition_manifest_store(tmp_path):
    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(tmp_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="An AcquisitionManifestStore instance is required.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            None,
        )

def test_service_rejects_manifest_store_using_different_vault(tmp_path):
    first_vault = tmp_path / "first"
    second_vault = tmp_path / "second"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        _,
    ) = make_acquisition_components(first_vault)

    (
        _,
        _,
        _,
        _,
        second_manifest_store,
    ) = make_acquisition_components(second_vault)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="All acquisition components must use the same evidence vault.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            second_manifest_store,
        )

def test_incomplete_result_can_preserve_partial_progress():
    result = make_result(
        outcome=AcquisitionOutcome.INCOMPLETE,
        stored_sha256=None,
        message="Evidence registration failed.",
    )

    assert result.evidence_id == "EVD-001"
    assert result.stored_path is not None

def test_service_accepts_components_using_same_vault(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

    assert service.vault_path == vault_path.resolve()
    assert service.objects_path.is_dir()
    assert service.quarantine_objects_path.is_dir()

def test_service_rejects_invalid_evidence_registry(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        _,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="A JSONEvidenceRegistry instance is required.",
    ):
        EvidenceAcquisitionService(
            None,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            acquisition_manifest_store,
        )

def test_service_rejects_missing_quarantine_objects_directory(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    (vault_path / "quarantine" / "objects").rmdir()

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Quarantine objects directory does not exist.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            acquisition_manifest_store,
        )

def test_service_rejects_invalid_quarantine_registry(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        _,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="A JSONQuarantineRegistry instance is required.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            None,
            custody_ledger,
            acquisition_journal,
            acquisition_manifest_store,
        )

def test_service_rejects_invalid_custody_ledger(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store
    ) = make_acquisition_components(vault_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="An EvidenceCustodyLedger instance is required.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            None,
            acquisition_journal,
            acquisition_manifest_store
        )

def test_service_rejects_invalid_acquisition_journal(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="An AcquisitionJournal instance is required.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            None,
            acquisition_manifest_store,
        )

def test_service_rejects_journal_using_different_vault(tmp_path):
    first_vault = tmp_path / "first-vault"
    second_vault = tmp_path / "second-vault"

    (
        first_registry,
        first_quarantine,
        first_custody,
        _,
        first_manifest_store,
    ) = make_acquisition_components(first_vault)

    (
        _,
        _,
        _,
        second_journal,
        _,
    ) = make_acquisition_components(second_vault)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="All acquisition components must use the same evidence vault.",
    ):
        EvidenceAcquisitionService(
            first_registry,
            first_quarantine,
            first_custody,
            second_journal,
            first_manifest_store,
        )

def test_service_rejects_custody_ledger_using_different_registry_instance(
    tmp_path,
):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        _,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    second_registry = JSONEvidenceRegistry(vault_path)
    different_custody_ledger = EvidenceCustodyLedger(second_registry)

    assert second_registry.vault_path == evidence_registry.vault_path
    assert second_registry is not evidence_registry

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Custody ledger must use the acquisition evidence registry.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            different_custody_ledger,
            acquisition_journal,
            acquisition_manifest_store,
        )

def test_service_retains_exact_dependency_instances(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
    evidence_registry,
    quarantine_registry,
    custody_ledger,
    acquisition_journal,
    acquisition_manifest_store,
)

    assert service.evidence_registry is evidence_registry
    assert service.quarantine_registry is quarantine_registry
    assert service.custody_ledger is custody_ledger
    assert service.acquisition_journal is acquisition_journal
    assert (
        service.acquisition_manifest_store
        is acquisition_manifest_store
    )

def test_service_rejects_components_using_different_vaults(tmp_path):
    first_vault = tmp_path / "first-vault"
    second_vault = tmp_path / "second-vault"

    (
        first_registry,
        first_quarantine,
        first_custody,
        first_journal,
        first_manifest_store,
    ) = make_acquisition_components(first_vault)

    (
        second_registry,
        second_quarantine,
        second_custody,
        second_journal,
        second_manifest_store,
    ) = make_acquisition_components(second_vault)
    with pytest.raises(
        EvidenceAcquisitionError,
        match="All acquisition components must use the same evidence vault.",
    ):
        EvidenceAcquisitionService(
            first_registry,
            first_quarantine,
            second_custody,
            second_journal,
            first_manifest_store,
        )

def test_service_rejects_missing_objects_directory(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    (vault_path / "objects").rmdir()

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Evidence objects directory does not exist.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            acquisition_manifest_store,
        )

def test_validate_request_accepts_valid_source_file(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

    source_path = tmp_path / "sample.log"
    source_path.write_text("Example security event", encoding="utf-8")

    result = service._validate_request(
        source_path,
        "Windows Event Log",
        "Analyst",
        "Sample security event log",
    )

    assert result == source_path.resolve()

def test_validate_request_rejects_non_path_source(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Source path must be a pathlib.Path.",
    ):
        service._validate_request(
            "sample.log",
            "Windows Event Log",
            "Analyst",
            "Sample security event log",
        )

@pytest.mark.parametrize(
    ("field_name", "source", "collected_by", "description", "expected_error"),
    [
        ("source", "", "Analyst", "Sample log", "Source"),
        ("collected_by", "Windows Event Log", " ", "Sample log", "Collected by"),
        ("description", "Windows Event Log", "Analyst", "", "Description"),
    ],
)
def test_validate_request_rejects_empty_metadata(
    tmp_path,
    field_name,
    source,
    collected_by,
    description,
    expected_error,
):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

    source_path = tmp_path / "sample.log"
    source_path.write_text("Example security event", encoding="utf-8")

    with pytest.raises(
        EvidenceAcquisitionError,
        match=f"{expected_error} must be a non-empty string.",
    ):
        service._validate_request(
            source_path,
            source,
            collected_by,
            description,
        )

@pytest.mark.parametrize(
    ("source", "collected_by", "description", "expected_error"),
    [
        (None, "Analyst", "Sample log", "Source"),
        ("Windows Event Log", 123, "Sample log", "Collected by"),
        ("Windows Event Log", "Analyst", None, "Description"),
    ],
)
def test_validate_request_rejects_non_string_metadata(
    tmp_path,
    source,
    collected_by,
    description,
    expected_error,
):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    )

    source_path = tmp_path / "sample.log"
    source_path.write_text("Example security event", encoding="utf-8")

    with pytest.raises(
        EvidenceAcquisitionError,
        match=f"{expected_error} must be a non-empty string.",
    ):
        service._validate_request(
            source_path,
            source,
            collected_by,
            description,
        )

def test_validate_request_rejects_symbolic_link_source(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    )

    target_path = tmp_path / "original.log"
    target_path.write_text("Example security event", encoding="utf-8")

    link_path = tmp_path / "linked.log"

    try:
        link_path.symlink_to(target_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symbolic link creation is unavailable: {exc}")

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Symbolic link sources are not permitted.",
    ):
        service._validate_request(
            link_path,
            "Windows Event Log",
            "Analyst",
            "Sample security event log",
        )

def test_validate_request_rejects_directory_source(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    )

    source_path = tmp_path / "logs"
    source_path.mkdir()

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Source must be a regular file.",
    ):
        service._validate_request(
            source_path,
            "Windows Event Log",
            "Analyst",
            "Security log directory",
        )

def test_validate_request_rejects_missing_source_file(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,
    )

    source_path = tmp_path / "missing.log"

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Source file does not exist or cannot be resolved.",
    ):
        service._validate_request(
            source_path,
            "Windows Event Log",
            "Analyst",
            "Missing security log",
        )

def test_validate_request_rejects_source_inside_evidence_vault(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    )

    source_path = vault_path / "objects" / "existing.log"
    source_path.write_text(
        "Previously collected evidence",
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceAcquisitionError,
        match="Source file cannot be inside the evidence vault.",
    ):
        service._validate_request(
            source_path,
            "Evidence vault",
            "Analyst",
            "Previously collected evidence",
        )

def test_incomplete_result_preserves_partial_progress(tmp_path):
    original_path = tmp_path / "source.log"
    stored_path = tmp_path / "stored.log"
    evidence_id = "EVD-test-001"

    result = EvidenceAcquisitionService._incomplete_result(
        original_path=original_path,
        stage="COPY",
        message="Copy operation failed.",
        stored_path=stored_path,
        evidence_id=evidence_id,
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.original_path == original_path
    assert result.stored_path == stored_path
    assert result.evidence_id == evidence_id
    assert result.quarantine_id is None
    assert result.original_sha256 is None
    assert result.stored_sha256 is None
    assert result.stage == "COPY"
    assert result.message == "Copy operation failed."


def test_acquire_preserves_partial_copy_after_copy_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    partial_content = b"Partial evidence copy."

    def copy_then_fail(_source_path, stored_path):
        stored_path.write_bytes(partial_content)

        raise PermissionError(
            "Simulated copy failure."
        )

    monkeypatch.setattr(
        service,
        "_copy_source",
        copy_then_fail,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test partial copy failure.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "COPY"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.original_sha256 is not None
    assert result.stored_sha256 is None

    # The partial copy must remain available for reconciliation.
    assert result.stored_path.is_file()
    assert result.stored_path.read_bytes() == partial_content

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "COPY"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "COPY",
        "error_type": "PermissionError",
        "error_code": "COPY_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "COPY",
        "reason_code": "PARTIAL_COPY_UNCERTAIN",
    }

def test_acquire_records_copy_failure_without_destination_file(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    def fail_before_copy(_source_path, _stored_path):
        raise PermissionError(
            "Simulated failure before destination creation."
        )

    monkeypatch.setattr(
        service,
        "_copy_source",
        fail_before_copy,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test copy failure before destination creation.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "COPY"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.original_sha256 is not None
    assert result.stored_sha256 is None

    # No destination file should exist.
    assert not result.stored_path.exists()

    # The object directory should remain for reconciliation.
    assert result.stored_path.parent.is_dir()

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "COPY"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "COPY",
        "error_type": "PermissionError",
        "error_code": "COPY_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "COPY",
        "reason_code": "PARTIAL_COPY_UNCERTAIN",
    }

def test_incomplete_result_supports_failure_before_copy(tmp_path):
    original_path = tmp_path / "source.log"

    result = EvidenceAcquisitionService._incomplete_result(
        original_path=original_path,
        stage="SOURCE_HASH",
        message="Source could not be hashed.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stored_path is None
    assert result.evidence_id is None
    assert result.original_sha256 is None
    assert result.stored_sha256 is None

def test_create_object_directory_creates_unique_directory(tmp_path):
    components = make_acquisition_components(tmp_path / "vault")
    service = EvidenceAcquisitionService(*components)

    evidence_id = "EVD-test-001"

    result = service._create_object_directory(evidence_id)

    assert result == service.objects_path / evidence_id
    assert result.is_dir()


def test_create_object_directory_rejects_existing_directory(tmp_path):
    components = make_acquisition_components(tmp_path / "vault")
    service = EvidenceAcquisitionService(*components)

    evidence_id = "EVD-test-001"
    existing_directory = service.objects_path / evidence_id
    existing_directory.mkdir()

    with pytest.raises(FileExistsError):
        service._create_object_directory(evidence_id)

    assert existing_directory.is_dir()


def test_acquire_preserves_partially_created_object_directory(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    created_directories = []

    def create_then_fail(evidence_id):
        object_directory = service.objects_path / evidence_id
        object_directory.mkdir(exist_ok=False)

        created_directories.append(object_directory)

        raise PermissionError(
            "Simulated failure after directory creation."
        )

    monkeypatch.setattr(
        service,
        "_create_object_directory",
        create_then_fail,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test partial object directory creation.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "CREATE_OBJECT"
    assert result.stored_path is None
    assert result.evidence_id is None

    assert len(created_directories) == 1

    object_directory = created_directories[0]

    # The partially created directory must not be deleted.
    assert object_directory.is_dir()

    # No evidence file should have been copied into it.
    assert list(object_directory.iterdir()) == []

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "CREATE_OBJECT"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "CREATE_OBJECT",
        "error_type": "PermissionError",
        "error_code": "OBJECT_CREATION_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "CREATE_OBJECT",
        "reason_code": "OBJECT_CREATION_UNCERTAIN",
    }


def test_copy_source_copies_file_contents(tmp_path):
    source_path = tmp_path / "source.log"
    stored_path = tmp_path / "stored.log"
    source_path.write_bytes(b"security event evidence")

    EvidenceAcquisitionService._copy_source(
        source_path,
        stored_path,
    )

    assert stored_path.is_file()
    assert stored_path.read_bytes() == b"security event evidence"


def test_copy_source_propagates_filesystem_failure(tmp_path):
    source_path = tmp_path / "missing.log"
    stored_path = tmp_path / "stored.log"

    with pytest.raises(FileNotFoundError):
        EvidenceAcquisitionService._copy_source(
            source_path,
            stored_path,
        )

    assert not stored_path.exists()

def test_hash_file_returns_sha256_digest(tmp_path):
    import hashlib

    file_path = tmp_path / "evidence.log"
    content = b"evidence integrity test"
    file_path.write_bytes(content)

    result = EvidenceAcquisitionService._hash_file(file_path)

    expected = hashlib.sha256(content).hexdigest()
    assert result == expected


def test_hash_file_propagates_integrity_error(tmp_path):
    missing_path = tmp_path / "missing.log"

    from exceptions import EvidenceIntegrityError

    with pytest.raises(EvidenceIntegrityError):
        EvidenceAcquisitionService._hash_file(missing_path)

def test_source_is_stable_when_hashes_match():
    digest = "a" * 64

    assert EvidenceAcquisitionService._source_is_stable(
        digest,
        digest,
    ) is True


def test_source_is_unstable_when_hashes_differ():
    initial_digest = "a" * 64
    final_digest = "b" * 64

    assert EvidenceAcquisitionService._source_is_stable(
        initial_digest,
        final_digest,
    ) is False

def test_move_to_quarantine_moves_stored_file(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    components = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(*components)

    stored_path = vault_path / "objects" / "EVD-test" / "evidence.txt"
    stored_path.parent.mkdir()
    stored_path.write_text("evidence contents", encoding="utf-8")

    quarantine_id, quarantined_path = service._move_to_quarantine(
        stored_path
    )

    assert isinstance(quarantine_id, UUID)
    assert quarantined_path == (
        vault_path
        / "quarantine"
        / "objects"
        / str(quarantine_id)
        / "evidence.txt"
    )
    assert quarantined_path.read_text(encoding="utf-8") == (
        "evidence contents"
    )
    assert not stored_path.exists()


def test_move_to_quarantine_preserves_file_when_move_fails(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"
    components = make_acquisition_components(vault_path)

    service = EvidenceAcquisitionService(*components)

    stored_path = vault_path / "objects" / "EVD-test" / "evidence.txt"
    stored_path.parent.mkdir()
    stored_path.write_text("evidence contents", encoding="utf-8")

    def fail_replace(self, destination):
        raise OSError("Simulated move failure.")

    monkeypatch.setattr(Path, "replace", fail_replace)

    with pytest.raises(OSError, match="Simulated move failure"):
        service._move_to_quarantine(stored_path)

    assert stored_path.exists()
    assert stored_path.read_text(encoding="utf-8") == (
        "evidence contents"
    )

def test_acquire_records_source_hash_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    def fail_hash(_path):
        raise EvidenceIntegrityError(
            "Could not calculate source fingerprint."
        )

    monkeypatch.setattr(service, "_hash_file", fail_hash)

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test source hash failure.",
    )

    # 1. Verify the incomplete acquisition result.
    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "SOURCE_HASH"
    assert result.stored_path is None
    assert result.evidence_id is None
    assert result.original_sha256 is None
    assert result.stored_sha256 is None

    # 2. Verify the operation requires reconciliation.
    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "SOURCE_HASH"
    assert operation["recovery_decision"] is None

    # 3. Verify both failure and reconciliation events.
    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "SOURCE_HASH",
        "error_type": "EvidenceIntegrityError",
        "error_code": "SOURCE_HASH_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "SOURCE_HASH",
        "reason_code": "SOURCE_HASH_UNAVAILABLE",
    }

def test_acquire_records_source_recheck_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    original_hash_file = service._hash_file
    hash_calls = 0

    def fail_source_recheck(path):
        nonlocal hash_calls
        hash_calls += 1

        if hash_calls == 3:
            raise EvidenceIntegrityError(
                "Could not recheck original source."
            )

        return original_hash_file(path)

    monkeypatch.setattr(
        service,
        "_hash_file",
        fail_source_recheck,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test source recheck failure.",
    )

    assert hash_calls == 3
    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "INTEGRITY_CHECK"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 is not None
    assert result.stored_sha256 is not None
    assert result.original_sha256 == result.stored_sha256

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "INTEGRITY_CHECK"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    integrity_events = [
        event
        for event in operation_events
        if event["event_type"] == "INTEGRITY_VERIFIED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "INTEGRITY_CHECK",
        "error_type": "EvidenceIntegrityError",
        "error_code": "SOURCE_RECHECK_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "INTEGRITY_CHECK",
        "reason_code": "SOURCE_RECHECK_UNAVAILABLE",
    }

    # Both required hashes were not successfully obtained.
    assert integrity_events == []

def test_acquire_records_stored_hash_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    original_hash_file = service._hash_file
    hash_calls = 0

    def fail_stored_hash(path):
        nonlocal hash_calls
        hash_calls += 1

        if hash_calls == 2:
            raise EvidenceIntegrityError(
                "Could not hash stored evidence."
            )

        return original_hash_file(path)

    monkeypatch.setattr(
        service,
        "_hash_file",
        fail_stored_hash,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test stored hash failure.",
    )

    # The initial source hash succeeded, but stored verification failed.
    assert hash_calls == 2
    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "INTEGRITY_CHECK"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 is not None
    assert result.stored_sha256 is None

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "INTEGRITY_CHECK"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    integrity_events = [
        event
        for event in operation_events
        if event["event_type"] == "INTEGRITY_VERIFIED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "INTEGRITY_CHECK",
        "error_type": "EvidenceIntegrityError",
        "error_code": "STORED_HASH_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "INTEGRITY_CHECK",
        "reason_code": "STORED_HASH_UNAVAILABLE",
    }

    # Verification must not be recorded as completed.
    assert integrity_events == []


def test_acquire_records_object_creation_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    def fail_object_creation(_evidence_id):
        raise PermissionError(
            "Simulated object directory permission failure."
        )

    monkeypatch.setattr(
        service,
        "_create_object_directory",
        fail_object_creation,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test object creation failure.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "CREATE_OBJECT"
    assert result.stored_path is None
    assert result.evidence_id is None
    assert result.original_sha256 is None
    assert result.stored_sha256 is None

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "CREATE_OBJECT"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "CREATE_OBJECT",
        "error_type": "PermissionError",
        "error_code": "OBJECT_CREATION_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "CREATE_OBJECT",
        "reason_code": "OBJECT_CREATION_UNCERTAIN",
    }

def test_acquire_records_uncertain_evidence_registration(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    evidence_registry = components[0]
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    original_register = evidence_registry.register

    def register_then_fail(record):
        original_register(record)

        raise EvidenceRegistryError(
            "Registration outcome is uncertain."
        )

    monkeypatch.setattr(
        evidence_registry,
        "register",
        register_then_fail,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test uncertain evidence registration.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "REGISTER_EVIDENCE"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 is not None
    assert result.stored_sha256 is not None
    assert result.original_sha256 == result.stored_sha256

    # The registration persisted even though the operation reported failure.
    registered_record = evidence_registry.get_by_id(
        result.evidence_id
    )

    assert registered_record is not None
    assert registered_record["sha256"] == result.stored_sha256

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "REGISTER_EVIDENCE"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "REGISTER_EVIDENCE",
        "error_type": "EvidenceRegistryError",
        "error_code": "EVIDENCE_REGISTRATION_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "REGISTER_EVIDENCE",
        "reason_code": "REGISTRATION_OUTCOME_UNCERTAIN",
    }

def test_acquire_records_uncertain_custody_event(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    custody_ledger = components[2]
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    original_record_event = custody_ledger.record_event

    def record_then_fail(event):
        original_record_event(event)

        raise EvidenceCustodyError(
            "Custody recording outcome is uncertain."
        )

    monkeypatch.setattr(
        custody_ledger,
        "record_event",
        record_then_fail,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test uncertain custody recording.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "RECORD_CUSTODY"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 == result.stored_sha256

    # The evidence registration must remain intact.
    registered_record = components[0].get_by_id(
        result.evidence_id
    )

    assert registered_record is not None

    # The custody event persisted despite the reported exception.
    custody_events = custody_ledger.get_events(
        result.evidence_id
    )

    assert len(custody_events) == 1
    assert custody_events[0].action == CustodyAction.COLLECTED

    operations = acquisition_journal.list_operations()

    assert len(operations) == 1

    operation = operations[0]

    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "RECORD_CUSTODY"
    assert operation["recovery_decision"] is None

    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation["operation_id"]
    ]

    failure_events = [
        event
        for event in operation_events
        if event["event_type"] == "FAILURE_RECORDED"
    ]

    reconciliation_events = [
        event
        for event in operation_events
        if event["event_type"] == "RECONCILIATION_REQUIRED"
    ]

    assert len(failure_events) == 1
    assert failure_events[0]["metadata"] == {
        "stage": "RECORD_CUSTODY",
        "error_type": "EvidenceCustodyError",
        "error_code": "CUSTODY_RECORDING_FAILED",
    }

    assert len(reconciliation_events) == 1
    assert reconciliation_events[0]["metadata"] == {
        "stage": "RECORD_CUSTODY",
        "reason_code": "CUSTODY_RECORDING_OUTCOME_UNCERTAIN",
    }

def test_acquire_records_registry_verification_failure(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    evidence_registry = components[0]
    custody_ledger = components[2]
    acquisition_journal = components[3]

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_path.write_bytes(b"Test security evidence.")

    original_get_by_id = evidence_registry.get_by_id
    registry_reads = 0

    def fail_verification_read(evidence_id):
        nonlocal registry_reads
        registry_reads += 1

        if registry_reads == 2:
            raise EvidenceRegistryError(
                "Registry verification read failed."
            )

        return original_get_by_id(evidence_id)

    monkeypatch.setattr(
        evidence_registry,
        "get_by_id",
        fail_verification_read,
    )

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test registry verification failure.",
    )

    # The first lookup occurs during custody recording.
    # The second lookup occurs during VERIFY_PERSISTENCE.
    assert registry_reads == 2

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "VERIFY_PERSISTENCE"
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 == result.stored_sha256

    # Confirm the registry record was actually persisted.
    registered_record = original_get_by_id(result.evidence_id)
    assert registered_record is not None

    # Confirm custody recording completed before verification failed.
    custody_events = custody_ledger.get_events(result.evidence_id)
    assert len(custody_events) == 1
    assert custody_events[0].action == CustodyAction.COLLECTED

    operations = acquisition_journal.list_operations()
    assert len(operations) == 1

    operation = operations[0]
    assert operation["state"] == "RECONCILIATION_REQUIRED"
    assert operation["active_stage"] == "VERIFY_PERSISTENCE"
    assert operation["recovery_decision"] is None

def test_acquire_registers_and_verifies_evidence(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "security.log"
    source_content = (
        b"Event ID: 4624\n"
        b"Account: test-user\n"
        b"Event: Successful logon\n"
    )
    source_path.write_bytes(source_content)

    result = service.acquire(
        source_path=source_path,
        source="Windows Security Event Log",
        collected_by="Test Analyst",
        description="Test security event evidence.",
    )

    # 1. Verify the acquisition result.
    assert result.outcome == AcquisitionOutcome.ACQUIRED
    assert result.original_path == source_path.resolve()
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.evidence_id is not None

    # 2. Verify source and stored evidence fingerprints.
    assert result.original_sha256 == result.stored_sha256

    assert result.stored_path.read_bytes() == source_content

    # 3. Verify evidence registry metadata.
    registered_record = evidence_registry.get_by_id(
        result.evidence_id
    )

    assert registered_record is not None
    assert registered_record["evidence_id"] == result.evidence_id
    assert registered_record["filename"] == source_path.name
    assert registered_record["sha256"] == result.stored_sha256
    assert registered_record["source"] == (
        "Windows Security Event Log"
    )
    assert registered_record["collected_by"] == "Test Analyst"
    assert registered_record["description"] == (
        "Test security event evidence."
    )

    # 4. Verify the custody event and its hash chain.
    custody_events = custody_ledger.get_events(
        result.evidence_id
    )

    assert len(custody_events) == 1
    assert custody_events[0].evidence_id == result.evidence_id
    assert custody_events[0].action.value == "COLLECTED"
    assert custody_events[0].actor == "Test Analyst"
    assert custody_ledger.verify_chain() is True

    # 5. Verify the journal and its final operation event.
    journal_events = acquisition_journal._load_verified_events()

    completed_events = [
        event
        for event in journal_events
        if (
            event["event_type"] == "COMPLETED"
            and event["metadata"]["evidence_id"] == result.evidence_id
        )
    ]

    assert len(completed_events) == 1

    operation_id = completed_events[0]["operation_id"]

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation_id
    ]

    assert operation_events[0]["event_type"] == "STARTED"
    assert operation_events[-1]["event_type"] == "COMPLETED"


def test_acquire_preserves_copy_when_source_changes_during_acquisition(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "changing.log"
    original_content = b"Original evidence content\n"
    changed_content = b"Modified evidence content\n"
    source_path.write_bytes(original_content)

    source_hash_calls = 0

    def controlled_hash(path):
        nonlocal source_hash_calls

        if path.resolve() == source_path.resolve():
            source_hash_calls += 1

            if source_hash_calls == 1:
                return "a" * 64

            source_path.write_bytes(changed_content)
            return "b" * 64

        return "a" * 64


    monkeypatch.setattr(service, "_hash_file", controlled_hash)

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="Test Analyst",
        description="Source stability test.",
    )

    # Acquisition must not report success.
    assert result.outcome == AcquisitionOutcome.INCOMPLETE

    # The original source remains available.
    assert source_path.read_bytes() == changed_content

    # The copied evidence is preserved, not deleted.
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.stored_path.read_bytes() == original_content

    # The fingerprints recorded for the initial source and copy agree.
    assert result.original_sha256 == result.stored_sha256

    # Incomplete evidence must not be registered as successfully acquired.
    assert evidence_registry.get_by_id(result.evidence_id) is None

    # No COLLECTED custody event should be recorded.
    assert custody_ledger.get_events(result.evidence_id) == []

    # The journal must record the need for reconciliation.
    journal_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == journal_events[0]["operation_id"]
    ]

    assert operation_events[-1]["event_type"] == (
        "RECONCILIATION_REQUIRED"
    )


def test_acquire_quarantines_stable_source_copy_mismatch(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"

    components = make_acquisition_components(vault_path)
    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "mismatched.log"
    source_content = b"Original source content\n"
    source_path.write_bytes(source_content)

    def controlled_hash(path):
        if path.resolve() == source_path.resolve():
            return "a" * 64

        return "b" * 64

    monkeypatch.setattr(service, "_hash_file", controlled_hash)

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="Test Analyst",
        description="Stable source mismatch test.",
    )

    # 1. Verify the acquisition outcome.
    assert result.outcome == AcquisitionOutcome.QUARANTINED
    assert isinstance(result.quarantine_id, UUID)
    assert result.evidence_id is not None
    assert result.stored_path is not None
    assert result.stored_path.is_file()

    # 2. Verify the fingerprints.
    assert result.original_sha256 == "a" * 64
    assert result.stored_sha256 == "b" * 64

    # 3. Verify the original source remains untouched.
    assert source_path.read_bytes() == source_content

    # 4. Verify the object was moved out of the evidence directory.
    original_object_path = (
        vault_path
        / "objects"
        / result.evidence_id
        / source_path.name
    )
    assert not original_object_path.exists()


    # 5. Verify it was not registered as trusted evidence.
    assert evidence_registry.get_by_id(result.evidence_id) is None

    # 6. Verify quarantine registration and audit consistency.
    quarantine_record = quarantine_registry.get_by_id(
        str(result.quarantine_id)
    )

    assert quarantine_record is not None
    assert quarantine_record["evidence_id"] == result.evidence_id
    assert quarantine_record["original_sha256"] == "a" * 64
    assert quarantine_record["stored_sha256"] == "b" * 64
    assert quarantine_record["integrity_result"] == "MISMATCH"
    assert quarantine_record["status"] == "PENDING_REVIEW"
    assert quarantine_record["review_history"] == []

    # 7. Quarantined evidence must not receive a COLLECTED event.
    assert custody_ledger.get_events(result.evidence_id) == []

    # 8. Verify the journal's terminal operation event.
    journal_events = acquisition_journal._load_verified_events()

    quarantine_events = [
        event
        for event in journal_events
        if (
            event["event_type"] == "QUARANTINED"
            and event["metadata"]["evidence_id"] == result.evidence_id
        )
    ]

    assert len(quarantine_events) == 1

    operation_id = quarantine_events[0]["operation_id"]

    operation_events = [
        event
        for event in journal_events
        if event["operation_id"] == operation_id
    ]

    assert operation_events[0]["event_type"] == "STARTED"
    assert operation_events[-1]["event_type"] == "QUARANTINED"
    assert (
        operation_events[-1]["metadata"]["quarantine_id"]
        == str(result.quarantine_id)
    )


def test_acquire_preserves_quarantined_object_when_registration_fails(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"
    components = make_acquisition_components(vault_path)

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "mismatched.log"
    source_content = b"Original source content\n"
    source_path.write_bytes(source_content)

    def controlled_hash(path):
        if path.resolve() == source_path.resolve():
            return "a" * 64

        return "b" * 64

    def fail_registry_write(records):
        raise QuarantineRegistryError(
            "Simulated registry persistence failure."
        )

    monkeypatch.setattr(service, "_hash_file", controlled_hash)
    monkeypatch.setattr(
        quarantine_registry,
        "_write_records",
        fail_registry_write,
    )

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="Test Analyst",
        description="Quarantine registration failure test.",
    )

    # The acquisition must not report successful quarantine.
    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "REGISTER_QUARANTINE"

    # Preserve all information needed to locate and investigate the object.
    assert result.evidence_id is not None
    assert isinstance(result.quarantine_id, UUID)
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 == "a" * 64
    assert result.stored_sha256 == "b" * 64

    # The original source must remain untouched.
    assert source_path.read_bytes() == source_content

    # It must not become trusted evidence or enter custody.
    assert evidence_registry.get_by_id(result.evidence_id) is None
    assert custody_ledger.get_events(result.evidence_id) == []

    # The audit event exists, but the registry projection is inconsistent.
    audit_events = quarantine_registry.audit_ledger.load()

    assert len(audit_events) == 1
    assert audit_events[0]["action"] == "REGISTERED"
    assert (
        audit_events[0]["quarantine_id"]
        == str(result.quarantine_id)
    )

    with pytest.raises(QuarantineRegistryError):
        quarantine_registry.load()

    # The journal must record failure and reconciliation, not success.
    operation_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in operation_events
        if event["event_type"] in {
            "FAILURE_RECORDED",
            "RECONCILIATION_REQUIRED",
            "QUARANTINED",
        }
    ]

    assert [event["event_type"] for event in operation_events] == [
        "FAILURE_RECORDED",
        "RECONCILIATION_REQUIRED",
    ]

    assert operation_events[0]["metadata"] == {
        "stage": "REGISTER_QUARANTINE",
        "error_type": "QuarantineRegistryError",
        "error_code": "QUARANTINE_REGISTRATION_FAILED",
    }

    assert operation_events[1]["metadata"] == {
        "stage": "REGISTER_QUARANTINE",
        "reason_code": "QUARANTINE_REGISTRATION_UNCERTAIN",
    }

def test_acquire_preserves_object_when_quarantine_move_fails(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"
    components = make_acquisition_components(vault_path)

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "mismatched.log"
    source_content = b"Original source content\n"
    source_path.write_bytes(source_content)

    def controlled_hash(path):
        if path.resolve() == source_path.resolve():
            return "a" * 64

        return "b" * 64

    def fail_replace(self, target):
        raise OSError("Simulated quarantine move failure.")

    monkeypatch.setattr(service, "_hash_file", controlled_hash)
    monkeypatch.setattr(Path, "replace", fail_replace)

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="Test Analyst",
        description="Quarantine movement failure test.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "QUARANTINE_MOVE"
    assert result.evidence_id is not None
    assert result.quarantine_id is None
    assert result.stored_path is not None
    assert result.stored_path.is_file()
    assert result.original_sha256 == "a" * 64
    assert result.stored_sha256 == "b" * 64
    assert source_path.read_bytes() == source_content

    assert evidence_registry.get_by_id(result.evidence_id) is None
    assert custody_ledger.get_events(result.evidence_id) == []
    assert quarantine_registry.load() == []

    operation_events = acquisition_journal._load_verified_events()
    operation_events = [
        event for event in operation_events
        if event["event_type"] in {
            "FAILURE_RECORDED",
            "RECONCILIATION_REQUIRED",
            "QUARANTINED",
        }
    ]

    assert [event["event_type"] for event in operation_events] == [
        "FAILURE_RECORDED",
        "RECONCILIATION_REQUIRED",
    ]

    assert operation_events[0]["metadata"] == {
        "stage": "QUARANTINE_MOVE",
        "error_type": "OSError",
        "error_code": "QUARANTINE_MOVE_FAILED",
    }

    assert operation_events[1]["metadata"] == {
        "stage": "QUARANTINE_MOVE",
        "reason_code": "QUARANTINE_MOVE_UNCERTAIN",
    }

def test_acquire_records_reconciliation_when_quarantined_object_is_missing(
    tmp_path,
    monkeypatch,
):
    vault_path = tmp_path / "evidence-vault"
    components = make_acquisition_components(vault_path)

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        acquisition_manifest_store,

    ) = components

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "missing-quarantine-object.log"
    source_content = b"Original source content\n"
    source_path.write_bytes(source_content)

    def controlled_hash(path):
        if path.resolve() == source_path.resolve():
            return "a" * 64

        return "b" * 64

    original_move = service._move_to_quarantine

    def move_then_remove(stored_path):
        quarantine_id, quarantined_path = original_move(
            stored_path
        )

        quarantined_path.unlink()

        return quarantine_id, quarantined_path

    monkeypatch.setattr(service, "_hash_file", controlled_hash)
    monkeypatch.setattr(
        service,
        "_move_to_quarantine",
        move_then_remove,
    )

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="Test Analyst",
        description="Missing quarantine object test.",
    )

    assert result.outcome == AcquisitionOutcome.INCOMPLETE
    assert result.stage == "QUARANTINE_VERIFY"

    assert result.evidence_id is not None
    assert isinstance(result.quarantine_id, UUID)

    assert result.stored_path is not None
    assert not result.stored_path.exists()

    assert result.original_sha256 == "a" * 64
    assert result.stored_sha256 == "b" * 64

    assert source_path.read_bytes() == source_content

    assert evidence_registry.get_by_id(result.evidence_id) is None
    assert custody_ledger.get_events(result.evidence_id) == []

    assert quarantine_registry.load() == []

    operation_events = acquisition_journal._load_verified_events()

    operation_events = [
        event
        for event in operation_events
        if event["event_type"] in {
            "RECONCILIATION_REQUIRED",
            "QUARANTINED",
        }
    ]

    assert [
        event["event_type"] for event in operation_events
    ] == ["RECONCILIATION_REQUIRED"]

    assert operation_events[0]["metadata"] == {
        "stage": "QUARANTINE_VERIFY",
        "reason_code": "QUARANTINE_OBJECT_MISSING",
    }

def test_service_rejects_invalid_acquisition_manifest_store(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    (
        evidence_registry,
        quarantine_registry,
        custody_ledger,
        acquisition_journal,
        _,
    ) = make_acquisition_components(vault_path)

    with pytest.raises(
        EvidenceAcquisitionError,
        match="An AcquisitionManifestStore instance is required.",
    ):
        EvidenceAcquisitionService(
            evidence_registry,
            quarantine_registry,
            custody_ledger,
            acquisition_journal,
            None,
        )

def test_find_unmatched_manifests_returns_empty_list(tmp_path):
    components = make_acquisition_components(
        tmp_path / "evidence-vault"
    )

    service = EvidenceAcquisitionService(*components)

    assert service.find_unmatched_manifests() == []


def test_find_unmatched_manifests_detects_missing_journal_operation(
    tmp_path,
):
    components = make_acquisition_components(
        tmp_path / "evidence-vault"
    )

    service = EvidenceAcquisitionService(*components)

    operation_id = str(uuid4())
    evidence_id = f"EVD-{uuid4()}"
    custody_event_id = str(uuid4())
    filename = "source.log"

    manifest = components[4].create(
        {
            "operation_id": operation_id,
            "evidence_id": evidence_id,
            "source_path": str((tmp_path / filename).resolve()),
            "filename": filename,
            "source": "Test source",
            "collected_by": "tester",
            "description": "Unmatched manifest test",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "expected_object_path": (
                f"objects/{evidence_id}/{filename}"
            ),
            "custody_event_id": custody_event_id,
        }
    )

    unmatched = service.find_unmatched_manifests()

    assert len(unmatched) == 1
    assert unmatched[0]["operation_id"] == operation_id
    assert unmatched[0]["manifest_hash"] == manifest["manifest_hash"]

def test_find_unmatched_manifests_ignores_matching_journal_operation(
    tmp_path,
):
    components = make_acquisition_components(
        tmp_path / "evidence-vault"
    )

    service = EvidenceAcquisitionService(*components)

    source_path = tmp_path / "source.log"
    source_path.write_text(
        "Sample evidence for reconciliation testing.",
        encoding="utf-8",
    )

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="tester",
        description="Matching manifest and journal test",
    )

    assert result.outcome == AcquisitionOutcome.ACQUIRED
    assert service.find_unmatched_manifests() == []

def test_find_unmatched_manifests_returns_only_unmatched_records(
    tmp_path,
):
    components = make_acquisition_components(
        tmp_path / "evidence-vault"
    )

    service = EvidenceAcquisitionService(*components)

    # Create one completed acquisition with a matching journal operation.
    source_path = tmp_path / "completed.log"
    source_path.write_text(
        "Completed evidence.",
        encoding="utf-8",
    )

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="tester",
        description="Completed acquisition",
    )

    assert result.outcome == AcquisitionOutcome.ACQUIRED

    # Create a second manifest without a corresponding journal operation.
    operation_id = str(uuid4())
    evidence_id = f"EVD-{uuid4()}"
    filename = "unmatched.log"

    unmatched_manifest = components[4].create(
        {
            "operation_id": operation_id,
            "evidence_id": evidence_id,
            "source_path": str((tmp_path / filename).resolve()),
            "filename": filename,
            "source": "Test source",
            "collected_by": "tester",
            "description": "Unmatched acquisition",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "expected_object_path": (
                f"objects/{evidence_id}/{filename}"
            ),
            "custody_event_id": str(uuid4()),
        }
    )

    # Reconciliation should identify only the unmatched manifest.
    unmatched = service.find_unmatched_manifests()

    assert len(unmatched) == 1
    assert unmatched[0]["operation_id"] == operation_id
    assert (
        unmatched[0]["manifest_hash"]
        == unmatched_manifest["manifest_hash"]
    )

def test_find_unmatched_manifests_rejects_corrupted_journal(tmp_path):
    components = make_acquisition_components(tmp_path)

    service = EvidenceAcquisitionService(*components)

    journal = components[3]

    journal.journal_path.write_text(
        "{invalid-json}\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid JSON",
    ):
        service.find_unmatched_manifests()



def test_find_orphaned_journal_operations_returns_empty_list(tmp_path):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    assert service.find_orphaned_journal_operations() == []


def test_find_orphaned_journal_operations_detects_missing_manifest(tmp_path):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    operation_id = str(uuid4())

    components[3].append_event(
        operation_id,
        "STARTED",
        "tester",
        {
            "source_filename": "orphaned.log",
            "manifest_hash": "a" * 64,
        },
    )

    orphaned = service.find_orphaned_journal_operations()

    assert len(orphaned) == 1
    assert orphaned[0]["operation_id"] == operation_id
    assert orphaned[0]["state"] == "IN_PROGRESS"


def test_find_orphaned_journal_operations_includes_terminal_operations(
    tmp_path,
):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    operation_id = str(uuid4())

    journal = components[3]

    journal.append_event(
        operation_id,
        "STARTED",
        "tester",
        {
            "source_filename": "completed.log",
            "manifest_hash": "b" * 64,
        },
    )

    journal.append_event(
        operation_id,
        "COMPLETED",
        "tester",
        {
            "evidence_id": "EVD-TEST",
        },
    )

    orphaned = service.find_orphaned_journal_operations()

    assert len(orphaned) == 1
    assert orphaned[0]["operation_id"] == operation_id
    assert orphaned[0]["state"] == "COMPLETED"


def test_find_orphaned_journal_operations_returns_only_orphaned_records(
    tmp_path,
):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    source_directory = tmp_path.parent / f"{tmp_path.name}-sources"
    source_directory.mkdir()

    source_path = source_directory / "matched.log"
    source_path.write_text(
        "Matched evidence.",
        encoding="utf-8",
    )

    result = service.acquire(
        source_path=source_path,
        source="Test source",
        collected_by="tester",
        description="Matched acquisition",
    )

    assert result.outcome == AcquisitionOutcome.ACQUIRED

    orphaned_operation_id = str(uuid4())

    components[3].append_event(
        orphaned_operation_id,
        "STARTED",
        "tester",
        {
            "source_filename": "orphaned.log",
            "manifest_hash": "c" * 64,
        },
    )

    orphaned = service.find_orphaned_journal_operations()

    assert len(orphaned) == 1
    assert orphaned[0]["operation_id"] == orphaned_operation_id
    assert orphaned[0]["state"] == "IN_PROGRESS"


def test_find_orphaned_journal_operations_rejects_corrupted_journal(
    tmp_path,
):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    journal = components[3]
    journal.journal_path.write_text(
        "{invalid-json}\n",
        encoding="utf-8",
    )

    with pytest.raises(
        AcquisitionJournalError,
        match="Invalid JSON",
    ):
        service.find_orphaned_journal_operations()


def test_find_orphaned_journal_operations_does_not_modify_storage(
    tmp_path,
):
    components = make_acquisition_components(tmp_path)
    service = EvidenceAcquisitionService(*components)

    operation_id = str(uuid4())

    components[3].append_event(
        operation_id,
        "STARTED",
        "tester",
        {
            "source_filename": "orphaned.log",
            "manifest_hash": "d" * 64,
        },
    )

    # Initialise the manifest lock before taking the storage snapshot.
    components[4].list_all()

    journal = components[3]

    journal_before = journal.journal_path.read_bytes()
    checkpoint_before = journal.checkpoint_path.read_bytes()

    manifest_directory = tmp_path / "manifests"
    manifests_before = sorted(
        path.name for path in manifest_directory.iterdir()
    )

    result = service.find_orphaned_journal_operations()

    assert len(result) == 1
    assert result[0]["operation_id"] == operation_id

    assert journal.journal_path.read_bytes() == journal_before
    assert journal.checkpoint_path.read_bytes() == checkpoint_before

    manifests_after = sorted(
        path.name for path in manifest_directory.iterdir()
    )
    assert manifests_after == manifests_before
