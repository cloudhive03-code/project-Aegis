
"""Persistent acquisition manifests for the Aegis evidence vault."""

import hashlib
import json
import os
import re
import tempfile

from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from threading import RLock
from uuid import UUID

import portalocker

from exceptions import AcquisitionManifestError


SCHEMA_VERSION = 1

MANIFEST_PREFIX = "acquisition-"
MANIFEST_SUFFIX = ".json"

MANIFEST_FIELDS = {
    "schema_version",
    "operation_id",
    "evidence_id",
    "source_path",
    "filename",
    "source",
    "collected_by",
    "description",
    "created_at",
    "expected_object_path",
    "custody_event_id",
    "manifest_hash",
}

CREATE_FIELDS = MANIFEST_FIELDS - {
    "schema_version",
    "manifest_hash",
}


SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")

MANIFEST_THREAD_LOCK = RLock()


def _reject_duplicate_keys(pairs):
    """Reject duplicate JSON object keys."""
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")

        result[key] = value

    return result


def _reject_json_constant(value):
    """Reject non-standard JSON constants such as NaN."""
    raise ValueError(f"Invalid JSON constant: {value}")


def _canonical_json(data):
    """Serialize data deterministically for fingerprint calculation."""
    content = {
        key: value
        for key, value in data.items()
        if key != "manifest_hash"
    }

    return json.dumps(
        content,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _calculate_manifest_hash(manifest):
    """Calculate the manifest's SHA-256 fingerprint."""
    serialized = _canonical_json(manifest).encode("utf-8")

    return hashlib.sha256(serialized).hexdigest()


def _validate_uuid(value, field_name):
    """Validate a canonical UUID string."""
    if not isinstance(value, str):
        raise AcquisitionManifestError(
            f"{field_name} must be a UUID string."
        )

    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise AcquisitionManifestError(
            f"{field_name} must contain a valid UUID."
        ) from exc

    if str(parsed) != value:
        raise AcquisitionManifestError(
            f"{field_name} must use canonical UUID formatting."
        )


def _validate_timestamp(value, field_name):
    """Require a timezone-aware UTC timestamp."""
    if not isinstance(value, str) or not value.strip():
        raise AcquisitionManifestError(
            f"{field_name} must be a non-empty timestamp string."
        )

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise AcquisitionManifestError(
            f"{field_name} must be a valid ISO 8601 timestamp."
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AcquisitionManifestError(
            f"{field_name} must include a timezone."
        )

    if parsed.utcoffset().total_seconds() != 0:
        raise AcquisitionManifestError(
            f"{field_name} must use UTC."
        )


def _validate_text(value, field_name, maximum=2000):
    """Validate required text fields."""
    if not isinstance(value, str):
        raise AcquisitionManifestError(
            f"{field_name} must be a string."
        )

    if not value.strip():
        raise AcquisitionManifestError(
            f"{field_name} cannot be empty."
        )

    if len(value) > maximum:
        raise AcquisitionManifestError(
            f"{field_name} exceeds the maximum length."
        )



def _validate_manifest(manifest, verify_hash=True):
    """Validate the complete immutable manifest schema and fingerprint."""
    if not isinstance(manifest, dict):
        raise AcquisitionManifestError(
            "Manifest must be a dictionary."
        )

    if set(manifest) != MANIFEST_FIELDS:
        raise AcquisitionManifestError(
            "Manifest contains missing or unexpected fields."
        )

    if (
        type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != SCHEMA_VERSION
    ):
        raise AcquisitionManifestError(
            "Unsupported manifest schema version."
        )

    _validate_uuid(
        manifest["operation_id"],
        "operation_id",
    )

    _validate_uuid(
        manifest["custody_event_id"],
        "custody_event_id",
    )

    evidence_id = manifest["evidence_id"]

    if not isinstance(evidence_id, str):
        raise AcquisitionManifestError(
            "evidence_id must be a string."
        )

    if not evidence_id.startswith("EVD-"):
        raise AcquisitionManifestError(
            "evidence_id must use the EVD- prefix."
        )

    _validate_uuid(
        evidence_id[4:],
        "evidence_id suffix",
    )

    source_path = manifest["source_path"]

    _validate_text(
        source_path,
        "source_path",
        maximum=4096,
    )

    if not Path(source_path).is_absolute():
        raise AcquisitionManifestError(
            "source_path must be an absolute path."
        )

    filename = manifest["filename"]

    _validate_text(
        filename,
        "filename",
        maximum=255,
    )

    if (
        filename in {".", ".."}
        or Path(filename).name != filename
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
    ):
        raise AcquisitionManifestError(
            "filename must be a safe filename without path components."
        )

    _validate_text(manifest["source"], "source")
    _validate_text(manifest["collected_by"], "collected_by")
    _validate_text(manifest["description"], "description")

    _validate_timestamp(
        manifest["created_at"],
        "created_at",
    )

    expected_path = f"objects/{evidence_id}/{filename}"

    if manifest["expected_object_path"] != expected_path:
        raise AcquisitionManifestError(
            "expected_object_path does not match the evidence identity."
        )

    if verify_hash:
        supplied_hash = manifest["manifest_hash"]

        if (
            not isinstance(supplied_hash, str)
            or not SHA256_PATTERN.fullmatch(supplied_hash)
        ):
            raise AcquisitionManifestError(
                "manifest_hash must be a valid SHA-256 digest."
            )

        expected_hash = _calculate_manifest_hash(manifest)

        if supplied_hash.lower() != expected_hash:
            raise AcquisitionManifestError(
                "Manifest fingerprint verification failed."
            )



class AcquisitionManifestStore:
    """Create, retrieve and verify immutable acquisition manifests."""

    def __init__(self, vault_path):
        try:
            self.vault_path = Path(vault_path).resolve(strict=True)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise AcquisitionManifestError(
                "Evidence vault path is invalid."
            ) from exc

        if not self.vault_path.is_dir():
            raise AcquisitionManifestError(
                "Evidence vault path must be a directory."
            )

        self.manifest_directory = self.vault_path / "manifests"

        if (
            not self.manifest_directory.is_dir()
            or self.manifest_directory.is_symlink()
        ):
            raise AcquisitionManifestError(
                "Evidence vault manifest directory is unavailable."
            )

        self.lock_path = (
            self.manifest_directory / "acquisition_manifest.lock"
        )

    def _manifest_path(self, operation_id):
        _validate_uuid(operation_id, "operation_id")

        return self.manifest_directory / (
            f"{MANIFEST_PREFIX}{operation_id}{MANIFEST_SUFFIX}"
        )

    @contextmanager
    def _locked(self):
        """Acquire both process-local and cross-process locks."""
        lock = portalocker.Lock(
            str(self.lock_path),
            mode="a",
            timeout=5,
            check_interval=0.05,
            fail_when_locked=False,
        )

        with MANIFEST_THREAD_LOCK:
            try:
                lock.acquire()
            except Exception as exc:
                raise AcquisitionManifestError(
                    "Unable to acquire the manifest lock."
                ) from exc

            try:
                yield
            finally:
                try:
                    lock.release()
                except Exception as exc:
                    raise AcquisitionManifestError(
                        "Unable to release the manifest lock."
                    ) from exc

    def _read_manifest(self, path):
        """Read and verify a manifest from disk."""
        if path.is_symlink():
            raise AcquisitionManifestError(
                "Manifest path cannot be a symbolic link."
            )

        try:
            with path.open("r", encoding="utf-8") as manifest_file:
                manifest = json.load(
                    manifest_file,
                    object_pairs_hook=_reject_duplicate_keys,
                    parse_constant=_reject_json_constant,
                )

        except FileNotFoundError:
            raise

        except (
            OSError,
            UnicodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
        ) as exc:
            raise AcquisitionManifestError(
                "Unable to read a valid acquisition manifest."
            ) from exc

        _validate_manifest(manifest)

        return manifest

    def _write_manifest(self, path, manifest):
        """Atomically replace a manifest file."""
        temporary_path = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.manifest_directory,
                prefix=".acquisition_manifest_",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:

                temporary_path = Path(temporary_file.name)

                json.dump(
                    manifest,
                    temporary_file,
                    indent=4,
                    ensure_ascii=False,
                    allow_nan=False,
                )

                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            os.replace(
                temporary_path,
                path,
            )

        except (OSError, TypeError, ValueError) as exc:
            raise AcquisitionManifestError(
                "Unable to persist acquisition manifest."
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

    def create(self, manifest):
        """Create a new manifest with a store-generated fingerprint."""
        if not isinstance(manifest, dict):
            raise AcquisitionManifestError(
                "Manifest input must be a dictionary."
            )

        if set(manifest) != CREATE_FIELDS:
            raise AcquisitionManifestError(
                "Manifest input contains missing or unexpected fields."
            )

        new_manifest = dict(manifest)
        new_manifest["schema_version"] = SCHEMA_VERSION
        new_manifest["manifest_hash"] = ""

        _validate_manifest(
            new_manifest,
            verify_hash=False,
        )

        new_manifest["manifest_hash"] = _calculate_manifest_hash(
            new_manifest
        )

        _validate_manifest(new_manifest)

        path = self._manifest_path(
            new_manifest["operation_id"]
        )

        with self._locked():
            if path.exists() or path.is_symlink():
                raise AcquisitionManifestError(
                    "A manifest already exists for this operation."
                )

            self._write_manifest(path, new_manifest)

        return dict(new_manifest)

    def get_by_operation_id(self, operation_id):
        """Retrieve one verified manifest, or return None if absent."""
        path = self._manifest_path(operation_id)

        with self._locked():
            try:
                manifest = self._read_manifest(path)
            except FileNotFoundError:
                return None

        if manifest["operation_id"] != operation_id:
            raise AcquisitionManifestError(
                "Manifest operation identity does not match its filename."
            )

        return dict(manifest)

    def list_all(self):
        """Return every verified manifest in the vault."""
        manifests = []

        with self._locked():
            paths = sorted(
                self.manifest_directory.glob(
                    f"{MANIFEST_PREFIX}*{MANIFEST_SUFFIX}"
                )
            )

            for path in paths:
                manifest = self._read_manifest(path)

                expected_name = (
                    f"{MANIFEST_PREFIX}"
                    f"{manifest['operation_id']}"
                    f"{MANIFEST_SUFFIX}"
                )

                if path.name != expected_name:
                    raise AcquisitionManifestError(
                        "Manifest filename does not match its operation identity."
                    )

                manifests.append(dict(manifest))

        return manifests
