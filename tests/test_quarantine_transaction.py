import portalocker
import pytest

import quarantine_transaction as transaction_module

from exceptions import QuarantineRegistryError


class FakeLock:
    def __init__(self, *args, **kwargs):
        self.acquired = False
        self.released = False

    def acquire(self):
        self.acquired = True
        return self

    def release(self):
        self.released = True


@pytest.fixture
def vault_path(tmp_path):
    quarantine_dir = tmp_path / "quarantine"
    quarantine_dir.mkdir()
    return tmp_path


def test_transaction_acquires_and_releases_lock(
    vault_path,
    monkeypatch,
):
    fake_lock = FakeLock()

    monkeypatch.setattr(
        transaction_module.portalocker,
        "Lock",
        lambda *args, **kwargs: fake_lock,
    )

    with transaction_module.quarantine_transaction(vault_path):
        assert fake_lock.acquired is True
        assert fake_lock.released is False

    assert fake_lock.released is True


def test_lock_acquisition_failure_is_wrapped(
    vault_path,
    monkeypatch,
):
    class FailingLock:
        def __init__(self, *args, **kwargs):
            pass

        def acquire(self):
            raise portalocker.exceptions.LockException(
                "Simulated lock failure."
            )

        def release(self):
            pytest.fail("Release must not run after failed acquisition.")

    monkeypatch.setattr(
        transaction_module.portalocker,
        "Lock",
        FailingLock,
    )

    with pytest.raises(
        QuarantineRegistryError,
        match="Unable to acquire quarantine transaction lock",
    ):
        with transaction_module.quarantine_transaction(vault_path):
            pytest.fail("Transaction body must not execute.")


def test_body_oserror_propagates_unchanged(
    vault_path,
    monkeypatch,
):
    fake_lock = FakeLock()

    monkeypatch.setattr(
        transaction_module.portalocker,
        "Lock",
        lambda *args, **kwargs: fake_lock,
    )

    original_error = OSError("Transaction I/O failure.")

    with pytest.raises(OSError) as exc_info:
        with transaction_module.quarantine_transaction(vault_path):
            raise original_error

    assert exc_info.value is original_error
    assert fake_lock.released is True


def test_body_lock_exception_propagates_unchanged(
    vault_path,
    monkeypatch,
):
    fake_lock = FakeLock()

    monkeypatch.setattr(
        transaction_module.portalocker,
        "Lock",
        lambda *args, **kwargs: fake_lock,
    )

    original_error = portalocker.exceptions.LockException(
        "Transaction body failure."
    )

    with pytest.raises(
        portalocker.exceptions.LockException
    ) as exc_info:
        with transaction_module.quarantine_transaction(vault_path):
            raise original_error

    assert exc_info.value is original_error
    assert fake_lock.released is True


def test_body_unexpected_exception_propagates_and_releases_lock(
    vault_path,
    monkeypatch,
):
    fake_lock = FakeLock()

    monkeypatch.setattr(
        transaction_module.portalocker,
        "Lock",
        lambda *args, **kwargs: fake_lock,
    )

    with pytest.raises(ValueError, match="Unexpected failure"):
        with transaction_module.quarantine_transaction(vault_path):
            raise ValueError("Unexpected failure.")

    assert fake_lock.released is True


def test_missing_quarantine_directory_is_rejected(tmp_path):
    with pytest.raises(
        QuarantineRegistryError,
        match="Quarantine directory does not exist",
    ):
        with transaction_module.quarantine_transaction(tmp_path):
            pytest.fail("Transaction body must not execute.")