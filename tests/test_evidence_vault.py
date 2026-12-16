from pathlib import Path

import pytest

from evidence_vault import (
    VAULT_DIRECTORIES,
    initialize_evidence_vault,
)
from exceptions import EvidenceVaultError


def test_initialize_evidence_vault_creates_directory_structure(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    result = initialize_evidence_vault(vault_path)

    assert result == vault_path
    assert vault_path.is_dir()

    for directory_name in VAULT_DIRECTORIES:
        assert (vault_path / directory_name).is_dir()


def test_initialize_evidence_vault_is_idempotent(tmp_path):
    vault_path = tmp_path / "evidence-vault"

    first_result = initialize_evidence_vault(vault_path)
    second_result = initialize_evidence_vault(vault_path)

    assert first_result == second_result

    for directory_name in VAULT_DIRECTORIES:
        assert (vault_path / directory_name).is_dir()

def test_initialize_evidence_vault_creates_quarantine_objects_directory(
    tmp_path,
):
    vault_path = tmp_path / "evidence-vault"

    initialize_evidence_vault(vault_path)

    quarantine_objects = vault_path / "quarantine" / "objects"

    assert quarantine_objects.is_dir()

def test_initialize_evidence_vault_uses_custom_path(tmp_path):
    custom_path = tmp_path / "custom-location"

    result = initialize_evidence_vault(base_path=custom_path)

    assert result == custom_path
    assert custom_path.is_dir()


def test_initialize_evidence_vault_preserves_existing_files(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    objects_path = vault_path / "objects"

    objects_path.mkdir(parents=True)

    evidence_file = objects_path / "sample.txt"
    evidence_file.write_text("Original evidence", encoding="utf-8")

    initialize_evidence_vault(vault_path)

    assert evidence_file.read_text(encoding="utf-8") == "Original evidence"


def test_initialize_evidence_vault_rejects_file_as_vault_path(tmp_path):
    invalid_path = tmp_path / "not-a-directory"
    invalid_path.write_text("This is a file", encoding="utf-8")

    with pytest.raises(EvidenceVaultError):
        initialize_evidence_vault(invalid_path)


def test_initialize_evidence_vault_rejects_path_inside_repository(
    tmp_path,
    monkeypatch,
):
    import evidence_vault

    monkeypatch.setattr(
        evidence_vault,
        "PROJECT_ROOT",
        tmp_path,
    )

    unsafe_path = tmp_path / "evidence-vault"

    with pytest.raises(
        EvidenceVaultError,
        match="outside the Aegis repository",
    ):
        initialize_evidence_vault(unsafe_path)

    assert not unsafe_path.exists()

def test_initialize_evidence_vault_wraps_path_resolution_error(
    tmp_path,
    monkeypatch,
):
    import evidence_vault

    vault_path = tmp_path / "evidence-vault"

    def fail_resolve(self, *args, **kwargs):
        raise OSError("Simulated path resolution failure")

    monkeypatch.setattr(
        Path,
        "resolve",
        fail_resolve,
    )

    with pytest.raises(
        EvidenceVaultError,
        match="Simulated path resolution failure",
    ):
        evidence_vault.initialize_evidence_vault(vault_path)

def test_initialize_evidence_vault_creates_acquisition_directory(
    tmp_path,
):
    vault_path = tmp_path / "evidence-vault"

    initialize_evidence_vault(vault_path)

    acquisition_path = vault_path / "acquisition"

    assert acquisition_path.is_dir()