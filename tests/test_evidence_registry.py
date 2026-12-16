
import json
import evidence_registry
import portalocker
import pytest

from evidence_registry import JSONEvidenceRegistry
from evidence_vault import initialize_evidence_vault
from exceptions import EvidenceRegistryError
from pathlib import Path


@pytest.fixture
def registry(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    initialize_evidence_vault(vault_path)

    return JSONEvidenceRegistry(vault_path=vault_path)


@pytest.fixture
def sample_evidence():
    return {
        "evidence_id": "EVD-001",
        "filename": "suspicious-email.eml",
        "stored_path": "objects/EVD-001/suspicious-email.eml",
        "sha256": "a" * 64,
        "collected_at": "2026-11-29T12:00:00+00:00",
        "source": "Email investigation",
        "collected_by": "Investigator",
        "description": "Suspicious email submitted for analysis",
    }


def test_registry_starts_empty(registry):
    assert registry.load() == []
    assert registry.list_all() == []


def test_registry_registers_and_retrieves_evidence(
    registry,
    sample_evidence,
):
    registry.register(sample_evidence)

    result = registry.get_by_id("EVD-001")

    assert result == sample_evidence


def test_registry_preserves_multiple_evidence_records(
    registry,
    sample_evidence,
):
    second_evidence = {
        **sample_evidence,
        "evidence_id": "EVD-002",
        "filename": "network-capture.pcap",
        "stored_path": "objects/EVD-002/network-capture.pcap",
    }

    registry.register(sample_evidence)
    registry.register(second_evidence)

    records = registry.list_all()

    assert len(records) == 2
    assert records[0]["evidence_id"] == "EVD-001"
    assert records[1]["evidence_id"] == "EVD-002"


def test_registry_rejects_duplicate_evidence_ids(
    registry,
    sample_evidence,
):
    registry.register(sample_evidence)

    with pytest.raises(EvidenceRegistryError, match="already exists"):
        registry.register(sample_evidence)


def test_registry_rejects_invalid_sha256(
    registry,
    sample_evidence,
):
    sample_evidence["sha256"] = "not-a-valid-hash"

    with pytest.raises(EvidenceRegistryError, match="SHA-256"):
        registry.register(sample_evidence)


def test_registry_rejects_missing_required_fields(
    registry,
    sample_evidence,
):
    del sample_evidence["collected_by"]

    with pytest.raises(EvidenceRegistryError):
        registry.register(sample_evidence)


def test_registry_does_not_overwrite_corrupted_json(
    registry,
    sample_evidence,
):
    registry_path = (
        registry.vault_path
        / "metadata"
        / "evidence_registry.json"
    )

    corrupted_content = '{"schema_version": 1, "evidence": '

    registry_path.write_text(
        corrupted_content,
        encoding="utf-8",
    )

    with pytest.raises(EvidenceRegistryError):
        registry.register(sample_evidence)

    assert registry_path.read_text(encoding="utf-8") == corrupted_content


def test_registry_returns_none_for_unknown_evidence_id(
    registry,
):
    assert registry.get_by_id("EVD-999") is None


@pytest.mark.parametrize(
    "invalid_record",
    [
        [],
        "not a dictionary",
        None,
    ],
)
def test_registry_rejects_non_dictionary_records(
    registry,
    invalid_record,
):
    with pytest.raises(EvidenceRegistryError):
        registry.register(invalid_record)


def test_registry_rejects_unexpected_fields(
    registry,
    sample_evidence,
):
    sample_evidence["unexpected"] = "not allowed"

    with pytest.raises(
        EvidenceRegistryError,
        match="unexpected fields",
    ):
        registry.register(sample_evidence)


@pytest.mark.parametrize(
    "field",
    [
        "evidence_id",
        "filename",
        "stored_path",
        "sha256",
        "collected_at",
        "source",
        "collected_by",
        "description",
    ],
)
def test_registry_rejects_empty_required_fields(
    registry,
    sample_evidence,
    field,
):
    sample_evidence[field] = "   "

    with pytest.raises(
        EvidenceRegistryError,
        match="non-empty string",
    ):
        registry.register(sample_evidence)


def test_registry_rejects_invalid_timestamp(
    registry,
    sample_evidence,
):
    sample_evidence["collected_at"] = "not-a-timestamp"

    with pytest.raises(
        EvidenceRegistryError,
        match="ISO 8601",
    ):
        registry.register(sample_evidence)


def test_registry_rejects_non_utc_timestamp(
    registry,
    sample_evidence,
):
    sample_evidence["collected_at"] = (
        "2026-11-29T12:00:00+01:00"
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="UTC",
    ):
        registry.register(sample_evidence)


def test_registry_rejects_windows_path_separators(
    registry,
    sample_evidence,
):
    sample_evidence["stored_path"] = (
        "objects\\EVD-001\\suspicious-email.eml"
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="forward slashes",
    ):
        registry.register(sample_evidence)


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../EVD-001/suspicious-email.eml",
        "objects/../suspicious-email.eml",
        "objects/EVD-002/suspicious-email.eml",
        "objects/EVD-001/another-file.eml",
        "/objects/EVD-001/suspicious-email.eml",
    ],
)
def test_registry_rejects_unsafe_stored_paths(
    registry,
    sample_evidence,
    unsafe_path,
):
    sample_evidence["stored_path"] = unsafe_path

    with pytest.raises(
        EvidenceRegistryError,
        match="valid relative path",
    ):
        registry.register(sample_evidence)


def test_registry_rejects_invalid_evidence_id_lookup(
    registry,
):
    with pytest.raises(
        EvidenceRegistryError,
        match="non-empty string",
    ):
        registry.get_by_id("")

def test_registry_rejects_missing_vault(tmp_path):
    missing_vault = tmp_path / "missing-vault"

    with pytest.raises(
        EvidenceRegistryError,
        match="vault does not exist",
    ):
        JSONEvidenceRegistry(vault_path=missing_vault)


def test_registry_rejects_missing_metadata_directory(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    vault_path.mkdir()

    with pytest.raises(
        EvidenceRegistryError,
        match="metadata directory does not exist",
    ):
        JSONEvidenceRegistry(vault_path=vault_path)

@pytest.mark.parametrize(
    ("registry_data", "expected_message"),
    [
        # Registry must be a JSON object
        (
            [],
            "JSON object",
        ),

        # Reject unsupported schema versions
        (
            {"schema_version": 2, "evidence": []},
            "unsupported schema version",
        ),

        # Reject Boolean values, even though True == 1 in Python
        (
            {"schema_version": True, "evidence": []},
            "unsupported schema version",
        ),

        # Reject floating-point values, even though 1.0 == 1 in Python
        (
            {"schema_version": 1.0, "evidence": []},
            "unsupported schema version",
        ),

        # Reject missing registry fields
        (
            {"schema_version": 1},
            "unexpected or missing fields",
        ),

        # Reject unexpected registry fields
        (
            {
                "schema_version": 1,
                "evidence": [],
                "unexpected": True,
            },
            "unexpected or missing fields",
        ),

        # Evidence must be a list
        (
            {
                "schema_version": 1,
                "evidence": "not-a-list",
            },
            "'evidence' field must be a list",
        ),
    ],
)
def test_registry_rejects_invalid_registry_structures(
    registry,
    registry_data,
    expected_message,
):
    registry.registry_path.write_text(
        json.dumps(registry_data),
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceRegistryError,
        match=expected_message,
    ):
        registry.load()

def test_registry_rejects_duplicate_ids_in_existing_file(
    registry,
    sample_evidence,
):
    registry.registry_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "evidence": [
                    sample_evidence,
                    sample_evidence,
                ],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="Duplicate evidence ID",
    ):
        registry.load()

def test_registry_rejects_invalid_record_when_loading(
    registry,
    sample_evidence,
):
    invalid_evidence = {
        **sample_evidence,
        "sha256": "invalid",
    }

    registry.registry_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "evidence": [invalid_evidence],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="SHA-256",
    ):
        registry.load()

def test_registry_cleans_up_temporary_file_when_replace_fails(
    registry,
    sample_evidence,
    monkeypatch,
):
    def fail_replace(source, destination):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(
        evidence_registry.os,
        "replace",
        fail_replace,
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="Failed to write evidence registry",
    ):
        registry.register(sample_evidence)

    assert not registry.registry_path.exists()

    temporary_files = list(
        registry.registry_path.parent.glob(
            ".evidence_registry_*.tmp"
        )
    )

    assert temporary_files == []

def test_registry_raises_error_when_lock_cannot_be_acquired(
    registry,
    sample_evidence,
    monkeypatch,
):
    def fail_lock(*args, **kwargs):
        raise portalocker.exceptions.LockException(
            "simulated lock failure"
        )

    monkeypatch.setattr(
        evidence_registry.portalocker,
        "Lock",
        fail_lock,
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="Could not acquire evidence registry lock",
    ):
        registry.register(sample_evidence)

    assert not registry.registry_path.exists()

@pytest.mark.parametrize(
    "invalid_evidence_id",
    [
        "../EVD-001",
        "EVD-001/extra",
        "EVD-001\\extra",
        ".",
        "..",
    ],
)
def test_registry_rejects_unsafe_evidence_ids(
    registry,
    sample_evidence,
    invalid_evidence_id,
):
    sample_evidence["evidence_id"] = invalid_evidence_id

    with pytest.raises(
        EvidenceRegistryError,
        match="valid relative path",
    ):
        registry.register(sample_evidence)


@pytest.mark.parametrize(
    "invalid_filename",
    [
        "../secret.txt",
        "folder/file.txt",
        "folder\\file.txt",
        ".",
        "..",
    ],
)
def test_registry_rejects_unsafe_filenames(
    registry,
    sample_evidence,
    invalid_filename,
):
    sample_evidence["filename"] = invalid_filename

    with pytest.raises(
        EvidenceRegistryError,
        match="valid relative path",
    ):
        registry.register(sample_evidence)

def test_registry_suppresses_temporary_file_cleanup_failure(
    registry,
    monkeypatch,
):
    original_unlink = Path.unlink

    def fail_replace(source, destination):
        raise OSError("simulated replace failure")

    def fail_temporary_unlink(self, *args, **kwargs):
        if self.name.startswith(".evidence_registry_"):
            raise OSError("simulated cleanup failure")

        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(
        evidence_registry.os,
        "replace",
        fail_replace,
    )

    monkeypatch.setattr(
        Path,
        "unlink",
        fail_temporary_unlink,
    )

    with pytest.raises(
        EvidenceRegistryError,
        match="Failed to write evidence registry",
    ):
        registry._write_records([])

    temporary_files = list(
        registry.registry_path.parent.glob(
            ".evidence_registry_*.tmp"
        )
    )

    assert len(temporary_files) == 1

    # Remove the deliberately retained test artifact.
    original_unlink(temporary_files[0])
