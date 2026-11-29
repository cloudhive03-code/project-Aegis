
import json
import os
import re
import tempfile

from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from threading import RLock

import portalocker

from evidence_paths import get_default_evidence_vault_path
from exceptions import EvidenceRegistryError


_REGISTRY_THREAD_LOCK = RLock()

SCHEMA_VERSION = 1

REQUIRED_FIELDS = {
    "evidence_id",
    "filename",
    "stored_path",
    "sha256",
    "collected_at",
    "source",
    "collected_by",
    "description",
}


class JSONEvidenceRegistry:
    """Manage evidence metadata in a local JSON registry."""

    def __init__(self, vault_path: Path | None = None):
        self.vault_path = (
            Path(vault_path)
            if vault_path is not None
            else get_default_evidence_vault_path()
        ).resolve()

        self.registry_path = (
            self.vault_path
            / "metadata"
            / "evidence_registry.json"
        )

        self.lock_path = self.registry_path.with_suffix(
            self.registry_path.suffix + ".lock"
        )

        if not self.vault_path.is_dir():
            raise EvidenceRegistryError(
                f"Evidence vault does not exist: {self.vault_path}"
            )

        metadata_path = self.vault_path / "metadata"

        if not metadata_path.is_dir():
            raise EvidenceRegistryError(
                f"Evidence metadata directory does not exist: "
                f"{metadata_path}"
            )

    @staticmethod
    def _validate_record(record: dict) -> None:
        """Validate the structure and values of an evidence record."""

        if not isinstance(record, dict):
            raise EvidenceRegistryError(
                "Evidence record must be a dictionary."
            )

        missing_fields = REQUIRED_FIELDS - record.keys()

        if missing_fields:
            raise EvidenceRegistryError(
                f"Evidence record is missing required fields: "
                f"{', '.join(sorted(missing_fields))}"
            )

        unexpected_fields = record.keys() - REQUIRED_FIELDS

        if unexpected_fields:
            raise EvidenceRegistryError(
                f"Evidence record contains unexpected fields: "
                f"{', '.join(sorted(unexpected_fields))}"
            )

        for field in REQUIRED_FIELDS:
            value = record[field]

            if not isinstance(value, str) or not value.strip():
                raise EvidenceRegistryError(
                    f"Evidence field '{field}' must be a non-empty string."
                )

        evidence_id = record["evidence_id"]
        filename = record["filename"]

        # Evidence IDs must be individual path components.
        if (
            evidence_id in {".", ".."}
            or "/" in evidence_id
            or "\\" in evidence_id
            or "\x00" in evidence_id
        ):
            raise EvidenceRegistryError(
                "Evidence stored_path must be a valid relative path "
                "inside its evidence object directory."
            )

        # Filenames must not contain path separators or traversal values.
        if (
            filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            raise EvidenceRegistryError(
                "Evidence stored_path must be a valid relative path "
                "inside its evidence object directory."
            )

        if not re.fullmatch(
            r"[a-fA-F0-9]{64}",
            record["sha256"],
        ):
            raise EvidenceRegistryError(
                "Evidence SHA-256 must contain exactly "
                "64 hexadecimal characters."
            )

        try:
            timestamp = datetime.fromisoformat(
                record["collected_at"]
            )
        except ValueError as exc:
            raise EvidenceRegistryError(
                "Evidence collected_at must be a valid ISO 8601 timestamp."
            ) from exc

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset() != timedelta(0)
        ):
            raise EvidenceRegistryError(
                "Evidence collected_at must be a timezone-aware UTC timestamp."
            )

        stored_path = record["stored_path"]

        # Validate the original path before PurePosixPath normalizes it.
        if "\\" in stored_path:
            raise EvidenceRegistryError(
                "Evidence stored_path must use forward slashes."
            )

        raw_path_parts = stored_path.split("/")

        if (
            any(part in {"", ".", ".."} for part in raw_path_parts)
            or "\x00" in stored_path
        ):
            raise EvidenceRegistryError(
                "Evidence stored_path must be a valid relative path "
                "inside its evidence object directory."
            )

        relative_path = PurePosixPath(stored_path)

        if (
            relative_path.is_absolute()
            or len(relative_path.parts) < 3
            or relative_path.parts[0] != "objects"
            or relative_path.parts[1] != evidence_id
            or relative_path.name != filename
        ):
            raise EvidenceRegistryError(
                "Evidence stored_path must be a valid relative path "
                "inside its evidence object directory."
            )

    def load(self) -> list[dict]:
        """Load and validate all evidence metadata records."""

        try:
            with self.registry_path.open(
                "r",
                encoding="utf-8",
            ) as registry_file:
                data = json.load(registry_file)

        except FileNotFoundError:
            return []

        except (json.JSONDecodeError, OSError) as exc:
            raise EvidenceRegistryError(
                f"Could not read evidence registry: {exc}"
            ) from exc

        if not isinstance(data, dict):
            raise EvidenceRegistryError(
                "Evidence registry must contain a JSON object."
            )

        schema_version = data.get("schema_version")

        if (
            type(schema_version) is not int
            or schema_version != SCHEMA_VERSION
        ):
            raise EvidenceRegistryError(
                "Evidence registry has an unsupported schema version."
            )

        if set(data) != {"schema_version", "evidence"}:
            raise EvidenceRegistryError(
                "Evidence registry contains unexpected or missing fields."
            )

        records = data["evidence"]

        if not isinstance(records, list):
            raise EvidenceRegistryError(
                "Evidence registry 'evidence' field must be a list."
            )

        seen_ids = set()

        for record in records:
            self._validate_record(record)

            evidence_id = record["evidence_id"]

            if evidence_id in seen_ids:
                raise EvidenceRegistryError(
                    f"Duplicate evidence ID found in registry: {evidence_id}"
                )

            seen_ids.add(evidence_id)

        return records

    def list_all(self) -> list[dict]:
        """Return all registered evidence records."""

        return self.load()

    def get_by_id(self, evidence_id: str) -> dict | None:
        """Retrieve an evidence record by its unique ID."""

        if not isinstance(evidence_id, str) or not evidence_id.strip():
            raise EvidenceRegistryError(
                "Evidence ID must be a non-empty string."
            )

        for record in self.load():
            if record["evidence_id"] == evidence_id:
                return record

        return None

    def _write_records(self, records: list[dict]) -> None:
        """Atomically write evidence metadata to the registry."""

        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.registry_path.parent,
                prefix=".evidence_registry_",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:

                temporary_path = Path(temporary_file.name)

                json.dump(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "evidence": records,
                    },
                    temporary_file,
                    indent=4,
                )

                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(
                temporary_path,
                self.registry_path,
            )

        except OSError as exc:
            raise EvidenceRegistryError(
                f"Failed to write evidence registry: {exc}"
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

    def register(self, evidence: dict) -> None:
        """Validate and register a new evidence metadata record."""

        evidence_record = dict(evidence) if isinstance(evidence, dict) else evidence

        self._validate_record(evidence_record)

        try:
            with _REGISTRY_THREAD_LOCK:
                with portalocker.Lock(
                    str(self.lock_path),
                    mode="a",
                    timeout=5,
                    check_interval=0.05,
                    fail_when_locked=False,
                ):
                    records = self.load()

                    evidence_id = evidence_record["evidence_id"]

                    if any(
                        record["evidence_id"] == evidence_id
                        for record in records
                    ):
                        raise EvidenceRegistryError(
                            f"Evidence ID already exists: {evidence_id}"
                        )

                    records.append(evidence_record)

                    self._write_records(records)

        except EvidenceRegistryError:
            raise

        except portalocker.exceptions.LockException as exc:
            raise EvidenceRegistryError(
                f"Could not acquire evidence registry lock: {exc}"
            ) from exc
