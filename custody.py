import hashlib
import json
import os
import re
import threading

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from uuid import UUID

import portalocker

from evidence_registry import JSONEvidenceRegistry
from exceptions import EvidenceCustodyError, EvidenceRegistryError

HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")

LEDGER_RECORD_FIELDS = {
    "event_id",
    "evidence_id",
    "timestamp",
    "actor",
    "action",
    "details",
    "previous_hash",
    "event_hash",
}
_CUSTODY_THREAD_LOCK = threading.RLock()

class CustodyAction(str, Enum):
    """Supported evidence custody operations."""

    COLLECTED = "COLLECTED"
    TRANSFERRED = "TRANSFERRED"
    ACCESSED = "ACCESSED"
    ANALYZED = "ANALYZED"
    RETURNED = "RETURNED"
    DISPOSED = "DISPOSED"

@dataclass(frozen=True)
class CustodyEvent:
    """Represent an immutable evidence custody event."""

    event_id: UUID
    evidence_id: str
    timestamp: datetime
    actor: str
    action: CustodyAction
    details: str

def _validate_custody_event(event: CustodyEvent) -> None:
    """Validate a custody event before it enters the ledger."""

    if not isinstance(event, CustodyEvent):
        raise EvidenceCustodyError(
            "Expected a CustodyEvent instance."
        )

    if not isinstance(event.event_id, UUID):
        raise EvidenceCustodyError(
            "Event ID must be a UUID."
        )

    if not isinstance(event.evidence_id, str) or not event.evidence_id.strip():
        raise EvidenceCustodyError(
            "Evidence ID must be a non-empty string."
        )

    if not isinstance(event.actor, str) or not event.actor.strip():
        raise EvidenceCustodyError(
            "Actor must be a non-empty string."
        )

    if not isinstance(event.action, CustodyAction):
        raise EvidenceCustodyError(
            "Unsupported custody action."
        )

    if not isinstance(event.details, str) or not event.details.strip():
        raise EvidenceCustodyError(
            "Event details must be a non-empty string."
        )

    if not isinstance(event.timestamp, datetime):
        raise EvidenceCustodyError(
            "Timestamp must be a datetime instance."
        )

    if (
        event.timestamp.tzinfo is None
        or event.timestamp.utcoffset() is None
    ):
        raise EvidenceCustodyError(
            "Timestamp must be timezone-aware."
        )

    if event.timestamp.utcoffset() != timezone.utc.utcoffset(event.timestamp):
        raise EvidenceCustodyError(
            "Timestamp must use UTC."
        )
def _serialize_custody_event(
    event: CustodyEvent,
) -> str:
    """Serialize a custody event into deterministic JSON."""

    _validate_custody_event(event)

    event_data = {
        "event_id": str(event.event_id),
        "evidence_id": event.evidence_id,
        "timestamp": event.timestamp.isoformat(),
        "actor": event.actor,
        "action": event.action.value,
        "details": event.details,
    }

    try:
        return json.dumps(
            event_data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    except (TypeError, ValueError) as exc:
        raise EvidenceCustodyError(
            f"Could not serialize custody event: {exc}"
        ) from exc
def _calculate_event_hash(
    event: CustodyEvent,
    previous_hash: str | None,
) -> str:
    """
    Calculate the SHA-256 hash for a custody event.

    The hash includes the previous event's hash,
    linking this event to the existing ledger.
    """

    _validate_custody_event(event)

    if previous_hash is not None:
        if (
            not isinstance(previous_hash, str)
            or not HASH_PATTERN.fullmatch(previous_hash)
        ):
            raise EvidenceCustodyError(
                "Previous hash must be a valid SHA-256 digest."
            )

    event_data = json.loads(
        _serialize_custody_event(event)
    )

    hash_payload = {
        "event": event_data,
        "previous_hash": previous_hash,
    }

    canonical_payload = json.dumps(
        hash_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        canonical_payload.encode("utf-8")
    ).hexdigest()

def _event_from_record(record: dict) -> CustodyEvent:
    """Reconstruct a custody event from a ledger record."""

    try:
        event = CustodyEvent(
            event_id=UUID(record["event_id"]),
            evidence_id=record["evidence_id"],
            timestamp=datetime.fromisoformat(record["timestamp"]),
            actor=record["actor"],
            action=CustodyAction(record["action"]),
            details=record["details"],
        )

    except (KeyError, TypeError, ValueError) as exc:
        raise EvidenceCustodyError(
            f"Invalid custody event data: {exc}"
        ) from exc

    _validate_custody_event(event)

    return event

class EvidenceCustodyLedger:
    """Manage the append-only evidence custody ledger."""

    def __init__(
        self,
        registry: JSONEvidenceRegistry,
    ) -> None:
        if not isinstance(registry, JSONEvidenceRegistry):
            raise EvidenceCustodyError(
                "A JSONEvidenceRegistry instance is required."
            )

        self.registry = registry
        self.vault_path = registry.vault_path
        self.custody_path = self.vault_path / "custody"

        if not self.custody_path.is_dir():
            raise EvidenceCustodyError(
                "Evidence custody directory does not exist: "
                f"{self.custody_path}"
            )

        self.ledger_path = (
            self.custody_path / "custody_ledger.jsonl"
        )

        self.lock_path = self.ledger_path.with_suffix(
            self.ledger_path.suffix + ".lock"
        )
    def _build_record(
        self,
        event: CustodyEvent,
        previous_hash: str | None,
    ) -> dict:
        """Build a complete custody ledger record."""

        _validate_custody_event(event)

        event_data = json.loads(
            _serialize_custody_event(event)
        )

        event_hash = _calculate_event_hash(
            event,
            previous_hash,
        )

        return {
            **event_data,
            "previous_hash": previous_hash,
            "event_hash": event_hash,
        }

    def _read_records(self) -> list[dict]:
        """
        Read custody records from the JSONL ledger.

        Reject malformed JSON and invalid record structures.
        Never silently repair or overwrite ledger history.
        """

        if not self.ledger_path.exists():
            return []

        records = []

        try:
            with self.ledger_path.open(
                "r",
                encoding="utf-8",
            ) as ledger_file:

                for line_number, line in enumerate(
                    ledger_file,
                    start=1,
                ):
                    if not line.strip():
                        raise EvidenceCustodyError(
                            "Empty ledger line detected at "
                            f"line {line_number}."
                        )

                    try:
                        record = json.loads(line)

                    except json.JSONDecodeError as exc:
                        raise EvidenceCustodyError(
                            "Invalid JSON in custody ledger at "
                            f"line {line_number}: {exc}"
                        ) from exc

                    if not isinstance(record, dict):
                        raise EvidenceCustodyError(
                            "Custody ledger record must be a JSON "
                            f"object at line {line_number}."
                        )

                    if set(record) != LEDGER_RECORD_FIELDS:
                        raise EvidenceCustodyError(
                            "Invalid custody ledger record fields "
                            f"at line {line_number}."
                        )

                    records.append(record)

        except OSError as exc:
            raise EvidenceCustodyError(
                f"Could not read custody ledger: {exc}"
            ) from exc

        return records

    def _read_verified_records(self) -> list[dict]:
        """Read and verify custody records under the shared ledger lock."""

        try:
            with _CUSTODY_THREAD_LOCK:
                with portalocker.Lock(
                    str(self.lock_path),
                    mode="a",
                    timeout=5,
                ):
                    records = self._read_records()
                    self._verify_records(records)

                    return records

        except EvidenceCustodyError:
            raise

        except (
            portalocker.exceptions.LockException,
            OSError,
        ) as exc:
            raise EvidenceCustodyError(
                f"Could not acquire custody ledger lock: {exc}"
            ) from exc

    def verify_chain(self) -> bool:
        """Verify the integrity and sequence of the custody ledger."""

        self._read_verified_records()

        return True

    def _verify_records(self, records: list[dict]) -> bool:
        """Verify an already-read sequence of custody records."""

        previous_hash = None

        for position, record in enumerate(records, start=1):
            stored_previous_hash = record["previous_hash"]
            stored_event_hash = record["event_hash"]

            if stored_previous_hash != previous_hash:
                raise EvidenceCustodyError(
                    "Custody chain link mismatch at "
                    f"record {position}."
                )

            if (
                not isinstance(stored_event_hash, str)
                or not HASH_PATTERN.fullmatch(stored_event_hash)
            ):
                raise EvidenceCustodyError(
                    "Invalid event hash at "
                    f"record {position}."
                )

            event = _event_from_record(record)

            expected_hash = _calculate_event_hash(
                event,
                previous_hash,
            )

            if stored_event_hash != expected_hash:
                raise EvidenceCustodyError(
                    "Custody event hash mismatch at "
                    f"record {position}."
                )

            previous_hash = stored_event_hash

        return True

    def record_event(
        self,
        event: CustodyEvent,
    ) -> None:
        """Validate and append a custody event to the ledger."""

        _validate_custody_event(event)

        try:
            evidence_record = self.registry.get_by_id(
                event.evidence_id
            )

        except EvidenceRegistryError as exc:
            raise EvidenceCustodyError(
                f"Could not verify evidence registration: {exc}"
            ) from exc

        if evidence_record is None:
            raise EvidenceCustodyError(
                f"Evidence ID is not registered: {event.evidence_id}"
            )

        try:
            with _CUSTODY_THREAD_LOCK:
                with portalocker.Lock(
                    str(self.lock_path),
                    mode="a",
                    timeout=5,
                ):
                    records = self._read_records()

                    self._verify_records(records)

                    if any(
                        record["event_id"] == str(event.event_id)
                        for record in records
                    ):
                        raise EvidenceCustodyError(
                            f"Custody event ID already exists: {event.event_id}"
                        )

                    previous_hash = (
                        records[-1]["event_hash"]
                        if records
                        else None
                    )

                    record = self._build_record(
                        event,
                        previous_hash,
                    )

                    serialized_record = json.dumps(
                        record,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )

                    with self.ledger_path.open(
                        "a",
                        encoding="utf-8",
                        newline="\n",
                    ) as ledger_file:
                        ledger_file.write(
                            serialized_record + "\n"
                        )
                        ledger_file.flush()
                        os.fsync(ledger_file.fileno())

        except EvidenceCustodyError:
            raise

        except portalocker.exceptions.LockException as exc:
            raise EvidenceCustodyError(
                f"Could not acquire custody ledger lock: {exc}"
            ) from exc

        except OSError as exc:
            raise EvidenceCustodyError(
                f"Could not write custody ledger: {exc}"
            ) from exc

    def get_events(
        self,
        evidence_id: str | None = None,
    ) -> list[CustodyEvent]:
        """Return verified custody events, optionally filtered by evidence ID."""

        if evidence_id is not None:
            if (
                not isinstance(evidence_id, str)
                or not evidence_id.strip()
            ):
                raise EvidenceCustodyError(
                    "Evidence ID must be a non-empty string."
                )

        records = self._read_verified_records()

        events = [
            _event_from_record(record)
            for record in records
        ]

        if evidence_id is not None:
            events = [
                event
                for event in events
                if event.evidence_id == evidence_id
            ]

        return events