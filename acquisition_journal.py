
import hashlib
import json
import os
import re
import tempfile
import uuid

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

import portalocker

from evidence_paths import get_default_evidence_vault_path
from exceptions import AcquisitionJournalError


SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64

HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")

VALID_STATES = {
    "IN_PROGRESS",
    "INTERRUPTED",
    "COMPLETED",
    "QUARANTINED",
    "RECONCILIATION_REQUIRED",
}

VALID_EVENT_TYPES = {
    "STARTED",
    "STAGE_STARTED",
    "STAGE_COMPLETED",
    "FAILURE_RECORDED",
    "INTERRUPTED",
    "RESUMED",
    "COMPLETED",
    "QUARANTINED",
    "RECONCILIATION_REQUIRED",
    "RECOVERY_REVIEWED",
    "INTEGRITY_VERIFIED",
}

EVENT_FIELDS = {
    "schema_version",
    "sequence",
    "event_id",
    "operation_id",
    "event_type",
    "timestamp",
    "actor",
    "metadata",
    "previous_hash",
    "event_hash",
}

CHECKPOINT_FIELDS = {
    "schema_version",
    "sequence",
    "event_hash",
}

MAX_METADATA_STRING_LENGTH = 200

METADATA_FIELDS = {
    "STARTED": {
        "source_filename",
        "manifest_hash",
    },
    "STAGE_STARTED": {
        "stage",
    },
    "STAGE_COMPLETED": {
        "stage",
        "result",
    },
    "FAILURE_RECORDED": {
        "stage",
        "error_type",
        "error_code",
    },
    "INTERRUPTED": {
        "stage",
        "reason_code",
    },
    "RESUMED": {
        "review_reference",
    },
    "COMPLETED": {
        "evidence_id",
    },
    "QUARANTINED": {
        "evidence_id",
        "quarantine_id",
    },
    "RECONCILIATION_REQUIRED": {
        "stage",
        "reason_code",
    },
    "RECOVERY_REVIEWED": {
        "review_reference",
        "decision",
    },
    "INTEGRITY_VERIFIED": {
        "original_sha256",
        "stored_sha256",
        "result",
    },
}

METADATA_TOKEN_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"
)

VALID_RECOVERY_DECISIONS = {
    "RESUME",
    "RECONCILE",
    "KEEP_BLOCKED",
}

JOURNAL_THREAD_LOCK = RLock()


def _serialize_canonical(data: dict) -> str:
    """Serialize journal data deterministically for hashing."""
    try:
        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise AcquisitionJournalError(
            "Unable to serialize acquisition journal data."
        ) from exc


def _reject_duplicate_json_keys(pairs):
    """Reject JSON objects containing duplicate keys."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise AcquisitionJournalError(
                f"Duplicate JSON object key: {key}"
            )

        result[key] = value

    return result

def _reject_json_constant(value):
    raise AcquisitionJournalError(
        f"Invalid JSON numeric constant: {value}."
    )

def _calculate_event_hash(event: dict) -> str:
    """Calculate the SHA-256 fingerprint of a journal event."""
    event_data = {
        key: value
        for key, value in event.items()
        if key != "event_hash"
    }

    payload = _serialize_canonical(event_data)

    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def _validate_uuid(value: str, field_name: str) -> None:
    """Validate a canonical UUID string."""
    if not isinstance(value, str):
        raise AcquisitionJournalError(
            f"{field_name} must be a UUID string."
        )

    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise AcquisitionJournalError(
            f"Invalid {field_name}."
        ) from exc

    if str(parsed) != value:
        raise AcquisitionJournalError(
            f"{field_name} must use canonical UUID format."
        )


def _validate_utc_timestamp(value: str) -> None:
    """Require a valid timezone-aware UTC timestamp."""
    if not isinstance(value, str) or not value.strip():
        raise AcquisitionJournalError(
            "Journal timestamp must be a non-empty string."
        )

    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as exc:
        raise AcquisitionJournalError(
            "Invalid journal timestamp."
        ) from exc

    if (
        timestamp.tzinfo is None
        or timestamp.utcoffset()
        != timezone.utc.utcoffset(timestamp)
    ):
        raise AcquisitionJournalError(
            "Journal timestamp must use UTC."
        )


def _validate_actor(actor: str) -> None:
    """Require an identifiable, non-empty actor."""
    if (
        not isinstance(actor, str)
        or not actor.strip()
        or len(actor) > 200
    ):
        raise AcquisitionJournalError(
            "Journal actor must be a non-empty string "
            "of at most 200 characters."
        )


def _validate_event_metadata(
    event_type: str,
    metadata: dict,
) -> None:
    """Validate metadata against the event-specific schema."""
    if (
        not isinstance(event_type, str)
        or event_type not in METADATA_FIELDS
    ):
        raise AcquisitionJournalError(
            "Unknown acquisition journal event type."
        )

    if not isinstance(metadata, dict):
        raise AcquisitionJournalError(
            "Journal event metadata must be a dictionary."
        )

    required_fields = METADATA_FIELDS[event_type]

    if set(metadata) != required_fields:
        raise AcquisitionJournalError(
            "Journal event metadata fields do not match "
            "the event schema."
        )

    for field_name, value in metadata.items():
        if not isinstance(value, str) or not value.strip():
            raise AcquisitionJournalError(
                f"Metadata field '{field_name}' must be "
                "a non-empty string."
            )

        if field_name == "decision":
            if value not in VALID_RECOVERY_DECISIONS:
                raise AcquisitionJournalError(
                    "Recovery decision must be RESUME, "
                    "RECONCILE, or KEEP_BLOCKED."
                )

        if field_name == "source_filename":
            if (
                len(value) > 255
                or value in {".", ".."}
                or "/" in value
                or "\\" in value
                or ":" in value
                or "\x00" in value
                or any(
                    character in value
                    for character in '<>"|?*'
                )
                or any(
                    ord(character) < 32
                    for character in value
                )
            ):
                raise AcquisitionJournalError(
                    "Source filename must be a filename, "
                    "not a path."
                )

            continue

        if (
            len(value) > MAX_METADATA_STRING_LENGTH
            or METADATA_TOKEN_PATTERN.fullmatch(value) is None
        ):
            raise AcquisitionJournalError(
                f"Metadata field '{field_name}' "
                "has an invalid format."
            )


    if event_type == "INTEGRITY_VERIFIED":
        original_hash = metadata["original_sha256"]
        stored_hash = metadata["stored_sha256"]
        result = metadata["result"]


        if (
            HASH_PATTERN.fullmatch(original_hash) is None
            or HASH_PATTERN.fullmatch(stored_hash) is None
        ):
            raise AcquisitionJournalError(
                "Integrity event requires two valid SHA-256 digests."
            )


        if result not in {"MATCH", "MISMATCH"}:
            raise AcquisitionJournalError(
                "Integrity result must be MATCH or MISMATCH."
            )

        hashes_match = original_hash == stored_hash


        if result == "MATCH" and not hashes_match:
            raise AcquisitionJournalError(
                "MATCH requires identical SHA-256 digests."
            )


        if result == "MISMATCH" and hashes_match:
            raise AcquisitionJournalError(
                "MISMATCH requires different SHA-256 digests."
            )



def _validate_event(event: dict) -> None:
    """Validate the complete structure and integrity of a journal event."""
    if not isinstance(event, dict):
        raise AcquisitionJournalError(
            "Journal event must be a dictionary."
        )

    if set(event) != EVENT_FIELDS:
        raise AcquisitionJournalError(
            "Journal event fields do not match the event schema."
        )

    schema_version = event["schema_version"]

    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != SCHEMA_VERSION
    ):
        raise AcquisitionJournalError(
            "Unsupported journal event schema version."
        )

    sequence = event["sequence"]

    if (
        isinstance(sequence, bool)
        or not isinstance(sequence, int)
        or sequence < 1
    ):
        raise AcquisitionJournalError(
            "Journal sequence must be a positive integer."
        )

    _validate_uuid(event["event_id"], "event_id")
    _validate_uuid(event["operation_id"], "operation_id")

    event_type = event["event_type"]

    if (
        not isinstance(event_type, str)
        or event_type not in VALID_EVENT_TYPES
    ):
        raise AcquisitionJournalError(
            "Unknown acquisition journal event type."
        )

    _validate_utc_timestamp(event["timestamp"])
    _validate_actor(event["actor"])

    _validate_event_metadata(
        event_type,
        event["metadata"],
    )

    for field_name in ("previous_hash", "event_hash"):
        value = event[field_name]

        if (
            not isinstance(value, str)
            or HASH_PATTERN.fullmatch(value) is None
        ):
            raise AcquisitionJournalError(
                f"Journal {field_name} must be "
                "a valid SHA-256 hash."
            )

    expected_hash = _calculate_event_hash(event)

    if event["event_hash"] != expected_hash:
        raise AcquisitionJournalError(
            "Journal event hash verification failed."
        )



def _derive_operation_summary(events: list) -> dict | None:
    """Derive an operation summary while enforcing stage transitions."""
    state = None
    recovery_decision = None
    recovery_review_reference = None
    active_stage = None
    integrity_result = None

    for event in events:
        if not isinstance(event, dict):
            raise AcquisitionJournalError(
                "Journal events must be dictionaries."
            )

        event_type = event.get("event_type")

        if (
            not isinstance(event_type, str)
            or event_type not in VALID_EVENT_TYPES
        ):
            raise AcquisitionJournalError(
                "Unknown acquisition journal event type."
            )

        metadata = event.get("metadata")
        _validate_event_metadata(event_type, metadata)

        if state is None:
            if event_type != "STARTED":
                raise AcquisitionJournalError(
                    "An operation must begin with STARTED."
                )

            state = "IN_PROGRESS"
            continue

        if state in {"COMPLETED", "QUARANTINED"}:
            raise AcquisitionJournalError(
                "An operation cannot transition after a terminal state."
            )

        if state in {"INTERRUPTED", "RECONCILIATION_REQUIRED"}:
            if recovery_decision == "RESUME":
                if event_type != "RESUMED":
                    raise AcquisitionJournalError(
                        "A RESUME decision must be followed "
                        "immediately by RESUMED."
                    )

                if (
                    metadata["review_reference"]
                    != recovery_review_reference
                ):
                    raise AcquisitionJournalError(
                        "RESUMED event does not reference "
                        "the authorising recovery review."
                    )

                state = "IN_PROGRESS"
                recovery_decision = None
                recovery_review_reference = None

                if active_stage == "INTEGRITY_CHECK":
                    integrity_result = None

                continue

            if event_type == "RECOVERY_REVIEWED":
                recovery_decision = metadata["decision"]
                recovery_review_reference = metadata["review_reference"]

                if (
                    recovery_decision == "RECONCILE"
                    and state == "INTERRUPTED"
                ):
                    state = "RECONCILIATION_REQUIRED"
                    recovery_decision = None
                    recovery_review_reference = None

                continue

            if (
                state == "INTERRUPTED"
                and event_type == "RECONCILIATION_REQUIRED"
            ):
                if (
                    active_stage is not None
                    and metadata["stage"] != active_stage
                ):
                    raise AcquisitionJournalError(
                        "Reconciliation stage does not match "
                        "the active stage."
                    )

                state = "RECONCILIATION_REQUIRED"
                recovery_decision = None
                recovery_review_reference = None
                continue

            raise AcquisitionJournalError(
                "An operation requiring recovery cannot continue "
                "without an explicit RESUME decision."
            )

        if state != "IN_PROGRESS":
            raise AcquisitionJournalError(
                "Unknown acquisition operation state."
            )

        if event_type == "STAGE_STARTED":
            stage = metadata["stage"]

            if active_stage is not None:
                raise AcquisitionJournalError(
                    "A stage cannot start while another stage is active."
                )

            active_stage = stage

            if stage == "INTEGRITY_CHECK":
                integrity_result = None

            continue

        if event_type == "INTEGRITY_VERIFIED":
            if active_stage != "INTEGRITY_CHECK":
                raise AcquisitionJournalError(
                    "Integrity verification must occur during "
                    "the INTEGRITY_CHECK stage."
                )

            if integrity_result is not None:
                raise AcquisitionJournalError(
                    "An operation cannot record integrity "
                    "verification more than once."
                )

            integrity_result = metadata["result"]
            continue

        if event_type == "STAGE_COMPLETED":
            stage = metadata["stage"]

            if active_stage is None:
                raise AcquisitionJournalError(
                    "A stage cannot complete before it starts."
                )

            if stage != active_stage:
                raise AcquisitionJournalError(
                    "Completed stage does not match the active stage."
                )

            if stage == "INTEGRITY_CHECK" and integrity_result is None:
                raise AcquisitionJournalError(
                    "INTEGRITY_CHECK cannot complete without "
                    "an INTEGRITY_VERIFIED event."
                )

            active_stage = None
            continue

        if event_type == "FAILURE_RECORDED":
            stage = metadata["stage"]

            if active_stage is None or stage != active_stage:
                raise AcquisitionJournalError(
                    "Recorded failure does not match the active stage."
                )

            continue

        if event_type == "INTERRUPTED":
            if (
                active_stage is not None
                and metadata["stage"] != active_stage
            ):
                raise AcquisitionJournalError(
                    "Interrupted stage does not match the active stage."
                )

            state = "INTERRUPTED"
            recovery_decision = None
            recovery_review_reference = None
            continue

        if event_type == "RECONCILIATION_REQUIRED":
            if (
                active_stage is not None
                and metadata["stage"] != active_stage
            ):
                raise AcquisitionJournalError(
                    "Reconciliation stage does not match "
                    "the active stage."
                )

            state = "RECONCILIATION_REQUIRED"
            recovery_decision = None
            recovery_review_reference = None
            continue

        if event_type in {"COMPLETED", "QUARANTINED"}:
            if active_stage is not None:
                raise AcquisitionJournalError(
                    "An operation cannot reach a terminal state "
                    "while a stage is active."
                )

            if (
                event_type == "COMPLETED"
                and integrity_result == "MISMATCH"
            ):
                raise AcquisitionJournalError(
                    "An operation with an integrity mismatch "
                    "cannot complete successfully."
                )

            state = event_type
            continue

        raise AcquisitionJournalError(
            "Invalid event for an in-progress operation."
        )

    if state is None:
        return None

    return {
        "state": state,
        "active_stage": active_stage,
        "recovery_decision": recovery_decision,
        "recovery_review_reference": recovery_review_reference,
    }


def _derive_operation_state(events: list) -> str | None:
    """Preserve the original state-only interface."""
    summary = _derive_operation_summary(events)

    if summary is None:
        return None

    return summary["state"]


class AcquisitionJournal:
    """Manage the append-only acquisition operation journal."""

    def __init__(self, vault_path: Path | None = None):
        try:
            self.vault_path = (
                Path(vault_path)
                if vault_path is not None
                else get_default_evidence_vault_path()
            ).resolve()

            if not self.vault_path.is_dir():
                raise AcquisitionJournalError(
                    f"Evidence vault does not exist: "
                    f"{self.vault_path}"
                )

            self.acquisition_path = (
                self.vault_path / "acquisition"
            )

            if not self.acquisition_path.is_dir():
                raise AcquisitionJournalError(
                    "Evidence acquisition directory does not exist: "
                    f"{self.acquisition_path}"
                )

        except OSError as exc:
            raise AcquisitionJournalError(
                "Could not resolve acquisition journal directory."
            ) from exc

        self.journal_path = (
            self.acquisition_path / "acquisition_journal.jsonl"
        )

        self.checkpoint_path = (
            self.acquisition_path / "acquisition_checkpoint.json"
        )

        self.snapshot_path = (
            self.acquisition_path / "acquisition_snapshot.json"
        )

        self.lock_path = (
            self.acquisition_path / "acquisition_journal.lock"
        )

    @contextmanager
    def _locked(self):
        """Acquire thread and process locks for journal operations."""
        with JOURNAL_THREAD_LOCK:
            lock = portalocker.Lock(
                str(self.lock_path),
                mode="a",
                timeout=5,
                check_interval=0.05,
                fail_when_locked=False,
            )

            try:
                lock.acquire()
            except (
                portalocker.exceptions.LockException,
                OSError,
            ) as exc:
                raise AcquisitionJournalError(
                    "Could not acquire acquisition journal lock."
                ) from exc

            try:
                yield
            finally:
                lock.release()

    def _write_checkpoint(
        self,
        sequence: int,
        event_hash: str,
    ) -> None:
        """Atomically persist the latest journal checkpoint."""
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
                prefix=".acquisition_checkpoint_",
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

                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(
                temporary_path,
                self.checkpoint_path,
            )

        except OSError as exc:
            raise AcquisitionJournalError(
                "Unable to persist acquisition journal checkpoint."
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

    def _append_event_record(self, event: dict) -> None:
        """Append and flush one validated event to the JSONL journal.

        The caller must hold the journal lock.
        """
        _validate_event(event)

        serialized_event = _serialize_canonical(event)

        try:
            with self.journal_path.open(
                "a",
                encoding="utf-8",
                newline="\n",
            ) as journal_file:

                journal_file.write(serialized_event + "\n")
                journal_file.flush()
                os.fsync(journal_file.fileno())

        except (OSError, UnicodeError) as exc:
            raise AcquisitionJournalError(
                "Unable to append acquisition journal event. "
                "The journal may contain a partial or uncommitted "
                "write; reconciliation is required before retrying."
            ) from exc

    def append_event(
        self,
        operation_id: str,
        event_type: str,
        actor: str,
        metadata: dict,
    ) -> dict:
        """Validate and append an acquisition operation event."""
        _validate_uuid(operation_id, "operation_id")
        _validate_actor(actor)

        if (
            not isinstance(event_type, str)
            or event_type not in VALID_EVENT_TYPES
        ):
            raise AcquisitionJournalError(
                "Unknown acquisition journal event type."
            )

        _validate_event_metadata(event_type, metadata)

        with self._locked():
            events = self._load_verified_events()

            operation_history = [
                item
                for item in events
                if item["operation_id"] == operation_id
            ]

            if not operation_history and event_type != "STARTED":
                raise AcquisitionJournalError(
                    "An operation must begin with STARTED."
                )

            if operation_history and event_type == "STARTED":
                raise AcquisitionJournalError(
                    "An operation cannot be started more than once."
                )

            previous_hash = (
                events[-1]["event_hash"]
                if events
                else GENESIS_HASH
            )

            event = {
                "schema_version": SCHEMA_VERSION,
                "sequence": len(events) + 1,
                "event_id": str(uuid.uuid4()),
                "operation_id": operation_id,
                "event_type": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "metadata": dict(metadata),
                "previous_hash": previous_hash,
            }

            event["event_hash"] = _calculate_event_hash(event)

            _validate_event(event)

            # Validate the proposed operation history before writing.
            _derive_operation_state(
                operation_history + [event]
            )

            # The JSONL event is authoritative.
            self._append_event_record(event)

            try:
                self._write_checkpoint(
                    event["sequence"],
                    event["event_hash"],
                )

            except AcquisitionJournalError as exc:
                raise AcquisitionJournalError(
                    "The event was appended, but its checkpoint "
                    "could not be updated. The journal requires "
                    "reconciliation before further writes."
                ) from exc

            return event

    def _load_verified_events(self) -> list[dict]:
        """Load and verify the complete acquisition journal."""
        events = []
        event_ids = set()
        operation_events = {}

        previous_hash = GENESIS_HASH
        expected_sequence = 1

        try:
            if self.journal_path.exists():
                with self.journal_path.open(
                    "r",
                    encoding="utf-8",
                ) as journal_file:

                    for line_number, line in enumerate(
                        journal_file,
                        start=1,
                    ):
                        if not line.strip():
                            raise AcquisitionJournalError(
                                f"Blank journal line at line "
                                f"{line_number}."
                            )

                        try:
                            event = json.loads(
                                line,
                                object_pairs_hook=_reject_duplicate_json_keys,
                                parse_constant=_reject_json_constant,
                            )
                        except json.JSONDecodeError as exc:
                            raise AcquisitionJournalError(
                                f"Invalid JSON at journal line "
                                f"{line_number}."
                            ) from exc

                        _validate_event(event)

                        if event["sequence"] != expected_sequence:
                            raise AcquisitionJournalError(
                                "Journal sequence is not continuous."
                            )

                        if event["previous_hash"] != previous_hash:
                            raise AcquisitionJournalError(
                                "Journal hash chain verification failed."
                            )

                        event_id = event["event_id"]

                        if event_id in event_ids:
                            raise AcquisitionJournalError(
                                "Duplicate journal event ID detected."
                            )

                        event_ids.add(event_id)

                        operation_id = event["operation_id"]

                        operation_events.setdefault(
                            operation_id,
                            [],
                        ).append(event)

                        events.append(event)

                        previous_hash = event["event_hash"]
                        expected_sequence += 1

            for operation_history in operation_events.values():
                try:
                    _derive_operation_state(operation_history)
                except AcquisitionJournalError as exc:
                    raise AcquisitionJournalError(
                        "Invalid event sequence in acquisition "
                        "operation history."
                    ) from exc

            if self.checkpoint_path.exists():
                try:
                    with self.checkpoint_path.open(
                        "r",
                        encoding="utf-8",
                    ) as checkpoint_file:
                        checkpoint = json.load(
                            checkpoint_file,
                            object_pairs_hook=_reject_duplicate_json_keys,
                            parse_constant=_reject_json_constant,
                        )

                except (
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                ) as exc:
                    raise AcquisitionJournalError(
                        "Acquisition journal checkpoint is invalid."
                    ) from exc

                if not events:
                    raise AcquisitionJournalError(
                        "Checkpoint exists without journal events."
                    )

                if (
                    not isinstance(checkpoint, dict)
                    or set(checkpoint) != CHECKPOINT_FIELDS
                ):
                    raise AcquisitionJournalError(
                        "Checkpoint fields do not match the schema."
                    )

                if (
                    isinstance(checkpoint["schema_version"], bool)
                    or not isinstance(
                        checkpoint["schema_version"],
                        int,
                    )
                    or checkpoint["schema_version"] != SCHEMA_VERSION
                ):
                    raise AcquisitionJournalError(
                        "Unsupported checkpoint schema version."
                    )

                if (
                    isinstance(checkpoint["sequence"], bool)
                    or not isinstance(checkpoint["sequence"], int)
                    or checkpoint["sequence"] < 1
                ):
                    raise AcquisitionJournalError(
                        "Checkpoint sequence is invalid."
                    )

                if (
                    not isinstance(checkpoint["event_hash"], str)
                    or HASH_PATTERN.fullmatch(
                        checkpoint["event_hash"]
                    ) is None
                ):
                    raise AcquisitionJournalError(
                        "Checkpoint event hash is invalid."
                    )

                final_event = events[-1]

                if (
                    checkpoint["sequence"] != final_event["sequence"]
                    or checkpoint["event_hash"]
                    != final_event["event_hash"]
                ):
                    raise AcquisitionJournalError(
                        "Checkpoint does not match the journal's "
                        "final event."
                    )

            elif events:
                raise AcquisitionJournalError(
                    "Journal contains events but its checkpoint "
                    "is missing."
                )

        except AcquisitionJournalError:
            raise

        except (
            OSError,
            UnicodeDecodeError,
            TypeError,
            ValueError,
        ) as exc:
            raise AcquisitionJournalError(
                "Could not read the acquisition journal."
            ) from exc

        return events


    def _build_operation_summaries(
        self,
        events: list[dict],
    ) -> list[dict]:
        """Build summaries from a fully verified event collection."""
        operation_events = {}

        for event in events:
            operation_id = event["operation_id"]

            operation_events.setdefault(
                operation_id,
                [],
            ).append(event)

        summaries = []

        for operation_id, history in operation_events.items():
            summary = _derive_operation_summary(history)

            if summary is None:
                continue

            summaries.append({
                "operation_id": operation_id,
                **summary,
                "event_count": len(history),
            })

        return summaries

    def get_operation(
        self,
        operation_id: str,
    ) -> dict | None:
        """Return one verified acquisition operation summary."""
        _validate_uuid(operation_id, "operation_id")

        with self._locked():
            events = self._load_verified_events()
            summaries = self._build_operation_summaries(events)

            for summary in summaries:
                if summary["operation_id"] == operation_id:
                    return summary

        return None

    def list_operations(self) -> list[dict]:
        """Return summaries for all verified acquisition operations."""
        with self._locked():
            events = self._load_verified_events()
            return self._build_operation_summaries(events)
