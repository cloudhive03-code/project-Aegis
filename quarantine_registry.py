
import hashlib
import json
import os
import re
import tempfile

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from threading import RLock
from uuid import UUID, uuid4

import portalocker

from exceptions import QuarantineRegistryError
from quarantine_audit import JSONQuarantineAuditLedger
from quarantine_transaction import quarantine_transaction

_QUARANTINE_THREAD_LOCK = RLock()

SCHEMA_VERSION = 2

HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")

REQUIRED_FIELDS = {
    "quarantine_id",
    "evidence_id",
    "filename",
    "quarantined_path",
    "original_sha256",
    "stored_sha256",
    "integrity_result",
    "reason",
    "quarantined_at",
    "status",
    "review_history",
    "record_hash",
}

IMMUTABLE_RECORD_FIELDS = {
    "quarantine_id",
    "evidence_id",
    "filename",
    "quarantined_path",
    "original_sha256",
    "stored_sha256",
    "integrity_result",
    "reason",
    "quarantined_at",
}

REVIEW_EVENT_FIELDS = {
    "event_id",
    "timestamp",
    "actor",
    "action",
    "findings",
    "previous_hash",
    "event_hash",
}

VALID_STATUSES = {
    "PENDING_REVIEW",
    "UNDER_REVIEW",
    "RETAINED",
}

VALID_REVIEW_ACTIONS = {
    "START_REVIEW",
    "RETAIN",
}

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
    """Serialize data consistently for cryptographic hashing."""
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
            "Unable to serialize quarantine data."
        ) from exc


def _calculate_record_hash(record: dict) -> str:
    """Fingerprint immutable quarantine metadata."""
    immutable_data = {
        field: record[field]
        for field in IMMUTABLE_RECORD_FIELDS
    }

    canonical_data = _serialize_canonical(immutable_data)

    return hashlib.sha256(
        canonical_data.encode("utf-8")
    ).hexdigest()


def _calculate_review_event_hash(
    event: dict,
    previous_hash: str,
) -> str:
    """Calculate a review event hash linked to the previous event."""
    event_data = {
        field: event[field]
        for field in (
            "event_id",
            "timestamp",
            "actor",
            "action",
            "findings",
        )
    }

    hash_payload = {
        "event": event_data,
        "previous_hash": previous_hash,
    }

    canonical_data = _serialize_canonical(hash_payload)

    return hashlib.sha256(
        canonical_data.encode("utf-8")
    ).hexdigest()


def _validate_timestamp(value: str) -> None:
    """Require a valid UTC ISO-8601 timestamp."""
    if not isinstance(value, str) or not value:
        raise QuarantineRegistryError(
            "Timestamp must be a non-empty string."
        )

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise QuarantineRegistryError(
            "Invalid timestamp format."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise QuarantineRegistryError(
            "Timestamp must include a timezone."
        )

    if parsed.utcoffset().total_seconds() != 0:
        raise QuarantineRegistryError(
            "Timestamp must use UTC."
        )


def _validate_digest(value: str, field_name: str) -> None:
    """Validate a SHA-256 hexadecimal digest."""
    if (
        not isinstance(value, str)
        or not HASH_PATTERN.fullmatch(value)
    ):
        raise QuarantineRegistryError(
            f"{field_name} must be a valid lowercase SHA-256 digest."
        )


def _validate_path_component(value: str, field_name: str) -> None:
    """Reject unsafe path components."""
    if (
        not isinstance(value, str)
        or not value
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or "\x00" in value
    ):
        raise QuarantineRegistryError(
            f"Invalid {field_name}."
        )


class JSONQuarantineRegistry:
    """Persistent registry for quarantined evidence and review history."""

    def __init__(self, vault_path: Path):
        if not isinstance(vault_path, Path):
            raise QuarantineRegistryError(
                "Vault path must be a pathlib.Path."
            )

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

        self.registry_path = (
            quarantine_dir / "quarantine_registry.json"
        )

        self.lock_path = (
            quarantine_dir / "quarantine_registry.json.lock"
        )
        self.audit_ledger = JSONQuarantineAuditLedger(
            self.vault_path
        )

    @staticmethod
    def _validate_review_event(event: dict) -> None:
        """Validate a review event and its cryptographic fingerprint."""
        if not isinstance(event, dict):
            raise QuarantineRegistryError(
                "Review event must be a dictionary."
            )

        if set(event) != REVIEW_EVENT_FIELDS:
            raise QuarantineRegistryError(
                "Invalid review event fields."
            )

        for field in (
            "event_id",
            "timestamp",
            "actor",
            "action",
            "findings",
        ):
            if (
                not isinstance(event[field], str)
                or not event[field].strip()
            ):
                raise QuarantineRegistryError(
                    f"Invalid review event field: {field}."
                )

        try:
            UUID(event["event_id"])
        except ValueError as exc:
            raise QuarantineRegistryError(
                "Invalid review event UUID."
            ) from exc

        _validate_timestamp(event["timestamp"])

        if event["action"] not in VALID_REVIEW_ACTIONS:
            raise QuarantineRegistryError(
                "Invalid review action."
            )

        _validate_digest(
            event["previous_hash"],
            "previous_hash",
        )

        _validate_digest(
            event["event_hash"],
            "event_hash",
        )

        expected_hash = _calculate_review_event_hash(
            event,
            event["previous_hash"],
        )

        if event["event_hash"] != expected_hash:
            raise QuarantineRegistryError(
                "Review event fingerprint mismatch."
            )

    @staticmethod
    def _validate_record(
        record: dict,
        require_hash: bool = True,
    ) -> None:
        """Validate a quarantine record and its complete review chain."""
        if not isinstance(record, dict):
            raise QuarantineRegistryError(
                "Quarantine record must be a dictionary."
            )

        expected_fields = (
            REQUIRED_FIELDS
            if require_hash
            else REQUIRED_FIELDS - {"record_hash"}
        )

        if set(record) != expected_fields:
            raise QuarantineRegistryError(
                "Invalid quarantine record fields."
            )

        string_fields = (
            "quarantine_id",
            "evidence_id",
            "filename",
            "quarantined_path",
            "integrity_result",
            "reason",
            "status",
        )

        for field in string_fields:
            if (
                not isinstance(record[field], str)
                or not record[field].strip()
            ):
                raise QuarantineRegistryError(
                    f"Invalid quarantine field: {field}."
                )

        _validate_path_component(
            record["quarantine_id"],
            "quarantine_id",
        )

        _validate_path_component(
            record["evidence_id"],
            "evidence_id",
        )

        _validate_path_component(
            record["filename"],
            "filename",
        )

        _validate_digest(
            record["original_sha256"],
            "original_sha256",
        )

        _validate_digest(
            record["stored_sha256"],
            "stored_sha256",
        )

        if record["integrity_result"] != "MISMATCH":
            raise QuarantineRegistryError(
                "Quarantine records must represent an integrity mismatch."
            )

        if (
            not isinstance(record["status"], str)
            or record["status"] not in VALID_STATUSES
        ):
            raise QuarantineRegistryError(
                "Invalid quarantine status."
            )

        _validate_timestamp(record["quarantined_at"])

        expected_path = PurePosixPath(
            "quarantine",
            "objects",
            record["quarantine_id"],
            record["filename"],
        ).as_posix()

        if record["quarantined_path"] != expected_path:
            raise QuarantineRegistryError(
                "Invalid quarantined evidence path."
            )

        if not isinstance(record["review_history"], list):
            raise QuarantineRegistryError(
                "Review history must be a list."
            )

        if require_hash:
            _validate_digest(
                record["record_hash"],
                "record_hash",
            )

            expected_hash = _calculate_record_hash(record)

            if record["record_hash"] != expected_hash:
                raise QuarantineRegistryError(
                    "Quarantine record fingerprint mismatch. "
                    "Original metadata may have been altered."
                )

        previous_hash = record["record_hash"] if require_hash else None

        seen_event_ids = set()

        for event in record["review_history"]:
            JSONQuarantineRegistry._validate_review_event(event)

            if event["event_id"] in seen_event_ids:
                raise QuarantineRegistryError(
                    "Duplicate review event ID."
                )

            seen_event_ids.add(event["event_id"])

            if require_hash and event["previous_hash"] != previous_hash:
                raise QuarantineRegistryError(
                    "Review history chain is broken."
                )

            if require_hash:
                previous_hash = event["event_hash"]

        # Enforce the exact permitted review lifecycle.
        actions = [
            event["action"]
            for event in record["review_history"]
        ]

        expected_actions = {
            "PENDING_REVIEW": [],
            "UNDER_REVIEW": ["START_REVIEW"],
            "RETAINED": ["START_REVIEW", "RETAIN"],
        }

        if actions != expected_actions[record["status"]]:
            raise QuarantineRegistryError(
                "Quarantine status does not match review history."
            )

    def _empty_registry(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "records": [],
        }

    def _load_registry_unlocked(self) -> list:
        """Load and validate registry records without acquiring locks."""
        if not self.registry_path.exists():
            return []

        try:
            with self.registry_path.open(
                "r",
                encoding="utf-8",
            ) as file:
                data = _load_strict_json(file.read())

        except (OSError, ValueError) as exc:
            raise QuarantineRegistryError(
                "Unable to read quarantine registry."
            ) from exc

        if (
            not isinstance(data, dict)
            or set(data) != {"schema_version", "records"}
        ):
            raise QuarantineRegistryError(
                "Invalid quarantine registry structure."
            )

        if (
            type(data["schema_version"]) is not int
            or data["schema_version"] != SCHEMA_VERSION
        ):
            raise QuarantineRegistryError(
                "Unsupported quarantine registry schema version."
            )

        records = data["records"]

        if not isinstance(records, list):
            raise QuarantineRegistryError(
                "Quarantine registry records must be a list."
            )

        seen_ids = set()

        for record in records:
            self._validate_record(record)

            quarantine_id = record["quarantine_id"]

            if quarantine_id in seen_ids:
                raise QuarantineRegistryError(
                    "Duplicate quarantine ID."
                )

            seen_ids.add(quarantine_id)

        return records

    def _load_verified_unlocked(self) -> list:
        """Load registry records and verify them against the audit ledger.

        The caller must already hold the shared quarantine transaction
        lock and the registry thread/file locks.
        """
        records = self._load_registry_unlocked()

        audit_events = (
            self.audit_ledger._load_in_transaction()
        )

        self._verify_audit_consistency(
            records,
            audit_events,
        )

        return records

    def _verify_audit_consistency(
        self,
        records: list,
        audit_events: list,
    ) -> None:
        """Verify registry records against their complete audit history."""

        registry_by_id = {
            record["quarantine_id"]: record
            for record in records
        }

        latest_snapshots = {}
        lifecycle_status = {}
        original_record_hashes = {}
        previous_snapshots = {}

        for event in audit_events:
            quarantine_id = event["quarantine_id"]
            action = event["action"]
            snapshot = event["record_snapshot"]

            self._validate_record(snapshot)

            if quarantine_id not in lifecycle_status:
                if action != "REGISTERED":
                    raise QuarantineRegistryError(
                        "Quarantine audit history must begin with REGISTERED."
                    )

                if (
                    snapshot["status"] != "PENDING_REVIEW"
                    or snapshot["review_history"]
                ):
                    raise QuarantineRegistryError(
                        "Invalid initial quarantine audit snapshot."
                    )

                lifecycle_status[quarantine_id] = "PENDING_REVIEW"
                original_record_hashes[quarantine_id] = (
                    snapshot["record_hash"]
                )

            else:
                if (
                    snapshot["record_hash"]
                    != original_record_hashes[quarantine_id]
                ):
                    raise QuarantineRegistryError(
                        "Quarantine record identity changed in audit history."
                    )
                previous_snapshot = previous_snapshots[quarantine_id]

                previous_history = previous_snapshot["review_history"]
                current_history = snapshot["review_history"]

                if (
                    current_history[:len(previous_history)]
                    != previous_history
                    or len(current_history) != len(previous_history) + 1
                ):
                    raise QuarantineRegistryError(
                        "Audit snapshot does not preserve review history."
                    )

                if current_history[-1]["action"] != action:
                    raise QuarantineRegistryError(
                        "Audit event action does not match review history."
                    )
                previous_status = lifecycle_status[quarantine_id]

                if (
                    action == "START_REVIEW"
                    and previous_status == "PENDING_REVIEW"
                ):
                    expected_status = "UNDER_REVIEW"
                    expected_actions = ["START_REVIEW"]

                elif (
                    action == "RETAIN"
                    and previous_status == "UNDER_REVIEW"
                ):
                    expected_status = "RETAINED"
                    expected_actions = ["START_REVIEW", "RETAIN"]

                else:
                    raise QuarantineRegistryError(
                        "Invalid quarantine audit lifecycle transition."
                    )

                actual_actions = [
                    item["action"]
                    for item in snapshot["review_history"]
                ]

                if (
                    snapshot["status"] != expected_status
                    or actual_actions != expected_actions
                ):
                    raise QuarantineRegistryError(
                        "Audit snapshot does not match its lifecycle transition."
                    )

                lifecycle_status[quarantine_id] = expected_status

            latest_snapshots[quarantine_id] = snapshot
            previous_snapshots[quarantine_id] = snapshot

        if set(registry_by_id) != set(latest_snapshots):
            raise QuarantineRegistryError(
                "Quarantine registry and audit ledger contain different records."
            )

        for quarantine_id, record in registry_by_id.items():
            if record != latest_snapshots[quarantine_id]:
                raise QuarantineRegistryError(
                    "Quarantine registry does not match its latest audit snapshot."
                )


    def load(self) -> list:
        """Load and verify quarantine records against the audit ledger."""
        with quarantine_transaction(self.vault_path):
            with _QUARANTINE_THREAD_LOCK:
                try:
                    with portalocker.Lock(
                        str(self.lock_path),
                        mode="a",
                        timeout=10,
                    ):
                        return self._load_verified_unlocked()

                except portalocker.exceptions.LockException as exc:
                    raise QuarantineRegistryError(
                        "Unable to acquire quarantine registry lock."
                    ) from exc

    def _write_records(self, records: list) -> None:
        """Atomically persist the registry."""
        data = {
            "schema_version": SCHEMA_VERSION,
            "records": records,
        }

        self.registry_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.registry_path.parent,
                prefix=".quarantine_registry_",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)

                json.dump(
                    data,
                    temporary_file,
                    indent=4,
                    ensure_ascii=False,
                    allow_nan=False,
                )

                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(
                temporary_path,
                self.registry_path,
            )

        except (OSError, TypeError, ValueError) as exc:
            raise QuarantineRegistryError(
                "Unable to write quarantine registry."
            ) from exc

        finally:
            if (
                temporary_path is not None
                and temporary_path.exists()
            ):
                try:
                    temporary_path.unlink()
                except OSError:
                    pass

    def register(self, record: dict) -> dict:
        """Register a quarantine record and append its audit event."""
        if not isinstance(record, dict):
            raise QuarantineRegistryError(
                "Quarantine record must be a dictionary."
            )

        quarantine_record = dict(record)

        if "record_hash" in quarantine_record:
            raise QuarantineRegistryError(
                "Record fingerprint must be generated by the registry."
            )

        self._validate_record(
            quarantine_record,
            require_hash=False,
        )

        quarantine_record["record_hash"] = (
            _calculate_record_hash(quarantine_record)
        )

        self._validate_record(quarantine_record)

        with quarantine_transaction(self.vault_path):
            with _QUARANTINE_THREAD_LOCK:
                try:
                    with portalocker.Lock(
                        str(self.lock_path),
                        mode="a",
                        timeout=10,
                    ):
                        records = self._load_verified_unlocked()

                        if any(
                            existing["quarantine_id"]
                            == quarantine_record["quarantine_id"]
                            for existing in records
                        ):
                            raise QuarantineRegistryError(
                                "Quarantine ID already exists."
                            )

                        records.append(quarantine_record)

                        self.audit_ledger._append_event_in_transaction(
                            quarantine_record["quarantine_id"],
                            "REGISTERED",
                            quarantine_record,
                        )

                        self._write_records(records)

                except portalocker.exceptions.LockException as exc:
                    raise QuarantineRegistryError(
                        "Unable to acquire quarantine registry lock."
                    ) from exc

        return dict(quarantine_record)

    def get_by_id(self, quarantine_id: str) -> dict | None:
        """Retrieve one quarantine record by ID."""
        if (
            not isinstance(quarantine_id, str)
            or not quarantine_id.strip()
        ):
            raise QuarantineRegistryError(
                "Quarantine ID must be a non-empty string."
            )

        records = self.load()

        for record in records:
            if record["quarantine_id"] == quarantine_id:
                return dict(record)

        return None

    def list_all(self) -> list:
        """Return all validated quarantine records."""
        return self.load()

    def append_review_event(
        self,
        quarantine_id: str,
        actor: str,
        action: str,
        findings: str,
    ) -> dict:
        """Append a chained review event and update the review status."""
        if (
            not isinstance(quarantine_id, str)
            or not quarantine_id.strip()
        ):
            raise QuarantineRegistryError(
                "Quarantine ID must be a non-empty string."
            )

        if not isinstance(actor, str) or not actor.strip():
            raise QuarantineRegistryError(
                "Review actor must be a non-empty string."
            )

        if not isinstance(action, str) or action not in VALID_REVIEW_ACTIONS:
            raise QuarantineRegistryError(
                "Invalid review action."
            )

        if not isinstance(findings, str) or not findings.strip():
            raise QuarantineRegistryError(
                "Review findings must be a non-empty string."
            )

        with quarantine_transaction(self.vault_path):
            with _QUARANTINE_THREAD_LOCK:
                try:
                    with portalocker.Lock(
                        str(self.lock_path),
                        mode="a",
                        timeout=10,
                    ):
                        records = self._load_verified_unlocked()

                        record = next(
                            (
                                item
                                for item in records
                                if item["quarantine_id"] == quarantine_id
                            ),
                            None,
                        )

                        if record is None:
                            raise QuarantineRegistryError(
                                "Quarantine record not found."
                            )

                        current_status = record["status"]

                        if (
                            current_status == "PENDING_REVIEW"
                            and action == "START_REVIEW"
                        ):
                            new_status = "UNDER_REVIEW"

                        elif (
                            current_status == "PENDING_REVIEW"
                            and action == "RETAIN"
                        ):
                            raise QuarantineRegistryError(
                                "Review must start before evidence can be retained."
                            )

                        elif (
                            current_status == "UNDER_REVIEW"
                            and action == "RETAIN"
                        ):
                            new_status = "RETAINED"

                        else:
                            raise QuarantineRegistryError(
                                "Invalid review transition."
                            )

                        previous_hash = (
                            record["review_history"][-1]["event_hash"]
                            if record["review_history"]
                            else record["record_hash"]
                        )

                        event = {
                            "event_id": str(uuid4()),
                            "timestamp": datetime.now(
                                timezone.utc
                            ).isoformat(),
                            "actor": actor,
                            "action": action,
                            "findings": findings,
                            "previous_hash": previous_hash,
                        }

                        event["event_hash"] = (
                            _calculate_review_event_hash(
                                event,
                                previous_hash,
                            )
                        )

                        self._validate_review_event(event)

                        record["review_history"].append(event)
                        record["status"] = new_status

                        self._validate_record(record)

                        self.audit_ledger._append_event_in_transaction(
                            quarantine_id,
                            action,
                            record,
                        )

                        self._write_records(records)

                        return dict(record)

                except portalocker.exceptions.LockException as exc:
                    raise QuarantineRegistryError(
                        "Unable to acquire quarantine registry lock."
                    ) from exc