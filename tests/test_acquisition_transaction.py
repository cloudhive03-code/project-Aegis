from pathlib import Path

import pytest

from acquisition_transaction import AcquisitionTransactionLock
from exceptions import EvidenceAcquisitionError


def make_vault(tmp_path):
    vault_path = tmp_path / "evidence-vault"
    vault_path.mkdir()
    return vault_path


def test_transaction_lock_initializes_for_valid_vault(tmp_path):
    vault_path = make_vault(tmp_path)

    transaction_lock = AcquisitionTransactionLock(vault_path)

    assert transaction_lock.vault_path == vault_path.resolve()
    assert transaction_lock.lock_path == (
        vault_path / "acquisition_transaction.lock"
    )


def test_transaction_lock_rejects_non_path_input(tmp_path):
    with pytest.raises(EvidenceAcquisitionError):
        AcquisitionTransactionLock(str(tmp_path))


def test_transaction_lock_rejects_missing_vault(tmp_path):
    with pytest.raises(EvidenceAcquisitionError):
        AcquisitionTransactionLock(tmp_path / "missing-vault")


def test_transaction_lock_rejects_file_as_vault(tmp_path):
    vault_file = tmp_path / "vault-file.txt"
    vault_file.write_text("not a directory", encoding="utf-8")

    with pytest.raises(EvidenceAcquisitionError):
        AcquisitionTransactionLock(vault_file)


def test_transaction_lock_creates_lock_file(tmp_path):
    vault_path = make_vault(tmp_path)
    transaction_lock = AcquisitionTransactionLock(vault_path)

    with transaction_lock.locked():
        assert transaction_lock.lock_path.exists()


def test_transaction_lock_can_be_acquired_again_after_release(tmp_path):
    vault_path = make_vault(tmp_path)
    transaction_lock = AcquisitionTransactionLock(vault_path)

    with transaction_lock.locked():
        pass

    with transaction_lock.locked():
        assert transaction_lock.lock_path.exists()


def test_transaction_lock_releases_after_exception(tmp_path):
    vault_path = make_vault(tmp_path)
    transaction_lock = AcquisitionTransactionLock(vault_path)

    with pytest.raises(RuntimeError, match="simulated failure"):
        with transaction_lock.locked():
            raise RuntimeError("simulated failure")

    with transaction_lock.locked():
        assert transaction_lock.lock_path.exists()


def test_separate_instances_coordinate_through_same_lock_file(tmp_path):
    vault_path = make_vault(tmp_path)

    first_lock = AcquisitionTransactionLock(vault_path)
    second_lock = AcquisitionTransactionLock(vault_path)

    assert first_lock.lock_path == second_lock.lock_path

    with first_lock.locked():
        pass

    with second_lock.locked():
        assert second_lock.lock_path.exists()