from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from typing import Iterator

import portalocker

from exceptions import QuarantineRegistryError


_TRANSACTION_THREAD_LOCK = RLock()


@contextmanager
def quarantine_transaction(
    vault_path: Path,
) -> Iterator[None]:
    """Coordinate quarantine operations across threads and processes."""

    if not isinstance(vault_path, Path):
        raise QuarantineRegistryError(
            "Vault path must be a pathlib.Path."
        )

    try:
        resolved_vault = vault_path.resolve()
        quarantine_dir = resolved_vault / "quarantine"

        if not quarantine_dir.is_dir():
            raise QuarantineRegistryError(
                "Quarantine directory does not exist."
            )

        lock_path = (
            quarantine_dir / "quarantine_transaction.lock"
        )

    except OSError as exc:
        raise QuarantineRegistryError(
            "Unable to initialize quarantine transaction."
        ) from exc

    with _TRANSACTION_THREAD_LOCK:
        lock = portalocker.Lock(
            str(lock_path),
            mode="a",
            timeout=10,
        )

        try:
            lock.acquire()
        except (
            portalocker.exceptions.LockException,
            OSError,
        ) as exc:
            raise QuarantineRegistryError(
                "Unable to acquire quarantine transaction lock."
            ) from exc

        try:
            yield
        finally:
            lock.release()