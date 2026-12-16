from contextlib import contextmanager
from pathlib import Path
from threading import RLock

import portalocker

from exceptions import EvidenceAcquisitionError


ACQUISITION_TRANSACTION_THREAD_LOCK = RLock()


class AcquisitionTransactionLock:
    """Coordinate acquisition startup writes across threads and processes."""

    def __init__(self, vault_path: Path):
        if not isinstance(vault_path, Path):
            raise EvidenceAcquisitionError(
                "Acquisition transaction vault path must be a pathlib.Path."
            )

        try:
            self.vault_path = vault_path.resolve(strict=True)
        except OSError as exc:
            raise EvidenceAcquisitionError(
                "Acquisition transaction vault does not exist."
            ) from exc

        if not self.vault_path.is_dir():
            raise EvidenceAcquisitionError(
                "Acquisition transaction vault must be a directory."
            )

        self.lock_path = (
            self.vault_path / "acquisition_transaction.lock"
        )

    @contextmanager
    def locked(self):
        """Acquire the in-process and cross-process transaction locks."""
        with ACQUISITION_TRANSACTION_THREAD_LOCK:
            file_lock = portalocker.Lock(
                str(self.lock_path),
                mode="a",
                timeout=5,
                check_interval=0.05,
                fail_when_locked=False,
            )

            try:
                file_lock.acquire()
            except (portalocker.exceptions.LockException, OSError) as exc:
                raise EvidenceAcquisitionError(
                    "Could not acquire the acquisition transaction lock."
                ) from exc

            try:
                yield
            finally:
                file_lock.release()