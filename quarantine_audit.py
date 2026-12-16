
import hashlib
import json
import os
import re
import tempfile

from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4

import portalocker

from exceptions import QuarantineRegistryError
from quarantine_transaction import quarantine_transaction

SCHEMA_VERSION = 1

GENESIS_HASH = "0" * 64

HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")

VALID_ACTIONS = {
    "REGISTERED",
    "START_REVIEW",
    "RETAIN",
}

EVENT_FIELDS = {
    "sequence",
    "event_id",
    "quarantine_id",
    "action",
    "timestamp",
    "record_snapshot",
    "previous_hash",
    "event_hash",
}

CHECKPOINT_FIELDS = {
    "schema_version",
    "sequence",
    "event_hash",
}

_AUDIT_THREAD_LOCK = RLock()

def _reject_duplicate_json_keys(pairs: list) -> dict:
    """Reject JSON objects containing duplicate keys."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(
                f"Duplicate JSON object key: {key!r}."
            )

        result[key] = value

    return result


def _reject_json_constant(value: str):
    """Reject non-standard JSON constants."""
    raise ValueError(
        f"Invalid JSON constant: {value}."
    )


def _load_strict_json(data: str):
    """Parse JSON while rejecting ambiguous or non-standard values."""
    return json.loads(
        data,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
    )

def _serialize_canonical(data: dict) -> str:
    """Serialize data deterministically for hashing."""
    try:
        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise QuarantineRegistryError(
            "Unable to serialize quarantine audit data."
        ) from exc


def _calculate_event_hash(event: dict) -> str:
    """Calculate the SHA-256 fingerprint of an audit event."""
    event_data = {
        key: value
        for key, value in event.items()
        if key != "event_hash"
    }

    payload = _serialize_canonical(event_data)

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


class JSONQuarantineAuditLedger:
    """Append-only audit ledger with a separate integrity checkpoint."""

    def __init__(self, vault_path: Path):
        if not isinstance(vault_path, Path):
            raise QuarantineRegistryError(
                "Vault path must be a pathlib.Path."
            )

        try:
            self.vault_path = vault_path.resolve()

            quarantine_dir = self.vault_path / "quarantine"

            if not self.vault_path.is_dir():
                raise QuarantineRegistryError(
                    "Evidence vault does not exist."
                )

            if not quarantine_dir.is_dir():
                raise QuarantineRegistryError(
                    "Quarantine directory does not exist."
                )

            self.ledger_path = (
                quarantine_dir / "quarantine_audit.jsonl"
            )

            self.checkpoint_path = (
                quarantine_dir / "quarantine_audit_checkpoint.json"
            )

            self.lock_path = (
                quarantine_dir / "quarantine_audit.lock"
            )

        except OSError as exc:
            raise QuarantineRegistryError(
                "Unable to initialize quarantine audit ledger."
            ) from exc

    @staticmethod
    def _validate_event(event: dict) -> None:
        """Validate the structure and fingerprint of an audit event."""
        if not isinstance(event, dict):
            raise QuarantineRegistryError(
                "Audit event must be a dictionary."
            )

        if set(event) != EVENT_FIELDS:
            raise QuarantineRegistryError(
                "Invalid quarantine audit event fields."
            )

        if (
            not isinstance(event["sequence"], int)
            or isinstance(event["sequence"], bool)
            or event["sequence"] < 1
        ):
            raise QuarantineRegistryError(
                "Invalid audit event sequence."
            )

        try:
            UUID(event["event_id"])
        except (ValueError, TypeError, AttributeError) as exc:
            raise QuarantineRegistryError(
                "Invalid audit event ID."
            ) from exc

        for field in ("quarantine_id", "action", "timestamp"):
            if (
                not isinstance(event[field], str)
                or not event[field].strip()
            ):
                raise QuarantineRegistryError(
                    f"Invalid audit event {field}."
                )

        if event["action"] not in VALID_ACTIONS:
            raise QuarantineRegistryError(
                "Invalid quarantine audit action."
            )

        try:
            timestamp = datetime.fromisoformat(
                event["timestamp"]
            )
        except ValueError as exc:
            raise QuarantineRegistryError(
                "Invalid audit event timestamp."
            ) from exc

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp)
        ):
            raise QuarantineRegistryError(
                "Audit event timestamp must use UTC."
            )

        snapshot = event["record_snapshot"]

        if not isinstance(snapshot, dict):
            raise QuarantineRegistryError(
                "Audit record snapshot must be a dictionary."
            )

        if snapshot.get("quarantine_id") != event["quarantine_id"]:
            raise QuarantineRegistryError(
                "Audit event and snapshot quarantine IDs differ."
            )

        if (
            not isinstance(snapshot.get("record_hash"), str)
            or not HASH_PATTERN.fullmatch(
                snapshot["record_hash"]
            )
        ):
            raise QuarantineRegistryError(
                "Invalid audit record fingerprint."
            )

        for field in ("previous_hash", "event_hash"):
            value = event[field]

            if (
                not isinstance(value, str)
                or not HASH_PATTERN.fullmatch(value)
            ):
                raise QuarantineRegistryError(
                    f"Invalid audit {field}."
                )

        expected_hash = _calculate_event_hash(event)

        if event["event_hash"] != expected_hash:
            raise QuarantineRegistryError(
                "Quarantine audit event fingerprint mismatch."
            )

    def _read_checkpoint(self) -> dict | None:
        """Read and validate the independent checkpoint."""
        if not self.checkpoint_path.exists():
            return None

        try:
            with self.checkpoint_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                checkpoint = _load_strict_json(file.read())

        except (OSError, ValueError) as exc:
            raise QuarantineRegistryError(
                "Unable to read quarantine audit checkpoint."
            ) from exc

        if (
            not isinstance(checkpoint, dict)
            or set(checkpoint) != CHECKPOINT_FIELDS
        ):
            raise QuarantineRegistryError(
                "Invalid quarantine audit checkpoint structure."
            )

        if (
            type(checkpoint["schema_version"]) is not int
            or checkpoint["schema_version"] != SCHEMA_VERSION
        ):
            raise QuarantineRegistryError(
                "Unsupported quarantine audit checkpoint version."
            )

        if (
            not isinstance(checkpoint["sequence"], int)
            or isinstance(checkpoint["sequence"], bool)
            or checkpoint["sequence"] < 1
        ):
            raise QuarantineRegistryError(
                "Invalid checkpoint sequence."
            )

        checkpoint_hash = checkpoint["event_hash"]

        if (
            not isinstance(checkpoint_hash, str)
            or not HASH_PATTERN.fullmatch(checkpoint_hash)
        ):
            raise QuarantineRegistryError(
                "Invalid checkpoint event fingerprint."
            )

        return checkpoint

    def _load_unlocked(self) -> list:
        """Load and verify the ledger while the caller holds the lock."""
        ledger_exists = self.ledger_path.exists()
        checkpoint = self._read_checkpoint()

        if not ledger_exists:
            if checkpoint is not None:
                raise QuarantineRegistryError(
                    "Audit ledger is missing but its checkpoint exists."
                )

            return []

        events = []

        try:
            with self.ledger_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                for line_number, line in enumerate(file, start=1):
                    if not line.strip():
                        raise QuarantineRegistryError(
                            f"Empty audit ledger line: {line_number}."
                        )

                    try:
                        event = _load_strict_json(line)
                    except ValueError as exc:
                        raise QuarantineRegistryError(
                            f"Malformed audit event at line {line_number}."
                        ) from exc

                    events.append(event)

        except OSError as exc:
            raise QuarantineRegistryError(
                "Unable to read quarantine audit ledger."
            ) from exc

        previous_hash = GENESIS_HASH

        for expected_sequence, event in enumerate(events, start=1):
            self._validate_event(event)

            if event["sequence"] != expected_sequence:
                raise QuarantineRegistryError(
                    "Quarantine audit sequence is invalid."
                )

            if event["previous_hash"] != previous_hash:
                raise QuarantineRegistryError(
                    "Quarantine audit hash chain is broken."
                )

            previous_hash = event["event_hash"]

        if events and checkpoint is None:
            raise QuarantineRegistryError(
                "Audit checkpoint is missing."
            )

        if not events and checkpoint is not None:
            raise QuarantineRegistryError(
                "Checkpoint exists without audit events."
            )

        if checkpoint is not None:
            latest_event = events[-1]

            if (
                checkpoint["sequence"] != latest_event["sequence"]
                or checkpoint["event_hash"] != latest_event["event_hash"]
            ):
                raise QuarantineRegistryError(
                    "Audit ledger does not match its integrity checkpoint."
                )

        return events

    def _load_in_transaction(self) -> list:
        """Load and verify events inside an existing transaction."""
        with _AUDIT_THREAD_LOCK:
            try:
                with portalocker.Lock(
                    str(self.lock_path),
                    mode="a",
                    timeout=10,
                ):
                    return self._load_unlocked()

            except portalocker.exceptions.LockException as exc:
                raise QuarantineRegistryError(
                    "Unable to acquire quarantine audit lock."
                ) from exc

    def load(self) -> list:
        """Load and verify all persisted audit events."""
        with quarantine_transaction(self.vault_path):
            return self._load_in_transaction()


    def _write_checkpoint(self, sequence: int, event_hash: str) -> None:
        """Atomically persist the latest ledger checkpoint."""
        checkpoint = {
            "schema_version": SCHEMA_VERSION,
            "sequence": sequence,
            "event_hash": event_hash,
        }

        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.checkpoint_path.parent,
                prefix=".quarantine_checkpoint_",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)

                json.dump(
                    checkpoint,
                    temporary_file,
                    indent=4,
                    allow_nan=False,
                )

                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(
                temporary_path,
                self.checkpoint_path,
            )

        except (OSError, TypeError, ValueError) as exc:
            raise QuarantineRegistryError(
                "Unable to persist quarantine audit checkpoint."
            ) from exc

        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass


    def _append_event_in_transaction(
        self,
        quarantine_id: str,
        action: str,
        record_snapshot: dict,
    ) -> dict:
        """Append an audit event inside an existing transaction."""

        if (
            not isinstance(quarantine_id, str)
            or not quarantine_id.strip()
        ):
            raise QuarantineRegistryError(
                "Quarantine ID must be a non-empty string."
            )

        if not isinstance(action, str) or action not in VALID_ACTIONS:
            raise QuarantineRegistryError(
                "Invalid quarantine audit action."
            )

        if not isinstance(record_snapshot, dict):
            raise QuarantineRegistryError(
                "Audit record snapshot must be a dictionary."
            )

        if record_snapshot.get("quarantine_id") != quarantine_id:
            raise QuarantineRegistryError(
                "Audit event and snapshot quarantine IDs differ."
            )

        snapshot = json.loads(
            _serialize_canonical(record_snapshot)
        )

        with _AUDIT_THREAD_LOCK:
            try:
                with portalocker.Lock(
                    str(self.lock_path),
                    mode="a",
                    timeout=10,
                ):
                    events = self._load_unlocked()

                    previous_hash = (
                        events[-1]["event_hash"]
                        if events
                        else GENESIS_HASH
                    )

                    event = {
                        "sequence": len(events) + 1,
                        "event_id": str(uuid4()),
                        "quarantine_id": quarantine_id,
                        "action": action,
                        "timestamp": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "record_snapshot": snapshot,
                        "previous_hash": previous_hash,
                    }

                    event["event_hash"] = _calculate_event_hash(
                        event
                    )

                    self._validate_event(event)

                    try:
                        with self.ledger_path.open(
                            "a",
                            encoding="utf-8",
                        ) as file:
                            file.write(
                                json.dumps(
                                    event,
                                    ensure_ascii=False,
                                    allow_nan=False,
                                ) + "\n"
                            )

                            file.flush()
                            os.fsync(file.fileno())

                    except OSError as exc:
                        raise QuarantineRegistryError(
                            "Unable to append quarantine audit event."
                        ) from exc

                    self._write_checkpoint(
                        event["sequence"],
                        event["event_hash"],
                    )

                    return event

            except portalocker.exceptions.LockException as exc:
                raise QuarantineRegistryError(
                    "Unable to acquire quarantine audit lock."
                ) from exc

    def append_event(
        self,
        quarantine_id: str,
        action: str,
        record_snapshot: dict,
    ) -> dict:
        """Append an audit event within a coordinated transaction."""

        with quarantine_transaction(self.vault_path):
            return self._append_event_in_transaction(
                quarantine_id,
                action,
                record_snapshot,
            )
