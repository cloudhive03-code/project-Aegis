
from pathlib import Path

import pytest

from evidence_paths import get_default_evidence_vault_path


def test_default_evidence_vault_path_uses_local_app_data(
    monkeypatch,
    tmp_path
):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    result = get_default_evidence_vault_path()

    expected = (
        tmp_path
        / "Aegis"
        / "evidence-vault"
    )

    assert result == expected
    assert isinstance(result, Path)


def test_default_evidence_vault_path_does_not_create_directory(
    monkeypatch,
    tmp_path
):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    result = get_default_evidence_vault_path()

    assert not result.exists()


def test_default_evidence_vault_path_requires_local_app_data(
    monkeypatch
):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)

    with pytest.raises(RuntimeError, match="LOCALAPPDATA"):
        get_default_evidence_vault_path()
