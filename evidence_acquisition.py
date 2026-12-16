import re
import shutil

from acquisition_journal import AcquisitionJournal
from acquisition_manifest import AcquisitionManifestStore
from acquisition_transaction import AcquisitionTransactionLock
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from uuid import UUID, uuid4

from custody import (
    CustodyAction,
    CustodyEvent,
    EvidenceCustodyLedger,
)
from evidence_integrity import calculate_sha256
from evidence_registry import JSONEvidenceRegistry
from exceptions import (
    AcquisitionManifestError,
    EvidenceAcquisitionError,
    EvidenceCustodyError,
    EvidenceIntegrityError,
    EvidenceRegistryError,
    QuarantineRegistryError,
)
from quarantine_registry import JSONQuarantineRegistry

HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class AcquisitionOutcome(str, Enum):
    """Supported evidence acquisition outcomes."""

    ACQUIRED = "ACQUIRED"
    QUARANTINED = "QUARANTINED"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class EvidenceAcquisitionResult:
    """Represent the immutable result of an evidence acquisition."""

    outcome: AcquisitionOutcome
    original_path: Path
    stored_path: Path | None
    evidence_id: str | None
    quarantine_id: UUID | None
    original_sha256: str | None
    stored_sha256: str | None
    stage: str
    message: str

    def __post_init__(self):
        """Validate result fields and outcome-specific invariants."""

        if not isinstance(self.outcome, AcquisitionOutcome):
            raise TypeError("Outcome must be an AcquisitionOutcome.")

        if not isinstance(self.original_path, Path):
            raise TypeError("Original path must be a Path.")

        if (
            self.stored_path is not None
            and not isinstance(self.stored_path, Path)
        ):
            raise TypeError("Stored path must be a Path or None.")

        if (
            self.evidence_id is not None
            and (
                not isinstance(self.evidence_id, str)
                or not self.evidence_id.strip()
            )
        ):
            raise TypeError("Evidence ID must be a non-empty string or None.")

        if (
            self.quarantine_id is not None
            and not isinstance(self.quarantine_id, UUID)
        ):
            raise TypeError("Quarantine ID must be a UUID or None.")

        for field_name, digest in (
            ("Original", self.original_sha256),
            ("Stored", self.stored_sha256),
        ):
            if digest is not None and (
                not isinstance(digest, str)
                or not HASH_PATTERN.fullmatch(digest)
            ):
                raise ValueError(f"{field_name} SHA-256 is invalid.")

        if not isinstance(self.stage, str) or not self.stage.strip():
            raise ValueError("Stage must be a non-empty string.")

        if not isinstance(self.message, str) or not self.message.strip():
            raise ValueError("Message must be a non-empty string.")

        if self.outcome == AcquisitionOutcome.ACQUIRED:
            self._validate_acquired()

        elif self.outcome == AcquisitionOutcome.QUARANTINED:
            self._validate_quarantined()

    def _validate_acquired(self):
        if not self.evidence_id:
            raise ValueError("Acquired result requires an evidence ID.")

        if self.stored_path is None:
            raise ValueError("Acquired result requires a stored path.")

        if self.quarantine_id is not None:
            raise ValueError("Acquired result cannot have a quarantine ID.")

        if (
            self.original_sha256 is None
            or self.stored_sha256 is None
            or self.original_sha256 != self.stored_sha256
        ):
            raise ValueError("Acquired result requires matching SHA-256 values.")

    def _validate_quarantined(self):
        if not self.evidence_id:
            raise ValueError(
                "Quarantined result requires an evidence ID."
            )

        if self.quarantine_id is None:
            raise ValueError("Quarantined result requires a quarantine ID.")

        if self.stored_path is None:
            raise ValueError("Quarantined result requires a stored path.")

        if (
            self.original_sha256 is None
            or self.stored_sha256 is None
            or self.original_sha256 == self.stored_sha256
        ):
            raise ValueError(
                "Quarantined result requires different SHA-256 values."
            )

class EvidenceAcquisitionService:
    """Coordinate evidence acquisition, verification and registration."""

    def __init__(
        self,
        evidence_registry: JSONEvidenceRegistry,
        quarantine_registry: JSONQuarantineRegistry,
        custody_ledger: EvidenceCustodyLedger,
        acquisition_journal: AcquisitionJournal,
        acquisition_manifest_store: AcquisitionManifestStore,
    ) -> None:
        if not isinstance(evidence_registry, JSONEvidenceRegistry):
            raise EvidenceAcquisitionError(
                "A JSONEvidenceRegistry instance is required."
            )

        if not isinstance(quarantine_registry, JSONQuarantineRegistry):
            raise EvidenceAcquisitionError(
                "A JSONQuarantineRegistry instance is required."
            )

        if not isinstance(custody_ledger, EvidenceCustodyLedger):
            raise EvidenceAcquisitionError(
                "An EvidenceCustodyLedger instance is required."
            )

        if not isinstance(acquisition_journal, AcquisitionJournal):
            raise EvidenceAcquisitionError(
                "An AcquisitionJournal instance is required."
            )

        if not isinstance(
            acquisition_manifest_store,
            AcquisitionManifestStore,
        ):
            raise EvidenceAcquisitionError(
                "An AcquisitionManifestStore instance is required."
            )

        vault_path = evidence_registry.vault_path

        if (
            quarantine_registry.vault_path != vault_path
            or custody_ledger.vault_path != vault_path
            or acquisition_journal.vault_path != vault_path
            or acquisition_manifest_store.vault_path != vault_path
        ):
            raise EvidenceAcquisitionError(
                "All acquisition components must use the same evidence vault."
            )

        if custody_ledger.registry is not evidence_registry:
            raise EvidenceAcquisitionError(
                "Custody ledger must use the acquisition evidence registry."
            )

        self.objects_path = vault_path / "objects"
        self.quarantine_objects_path = (
            vault_path / "quarantine" / "objects"
        )

        if not self.objects_path.is_dir():
            raise EvidenceAcquisitionError(
                "Evidence objects directory does not exist."
            )

        if not self.quarantine_objects_path.is_dir():
            raise EvidenceAcquisitionError(
                "Quarantine objects directory does not exist."
            )

        if not acquisition_journal.acquisition_path.is_dir():
            raise EvidenceAcquisitionError(
                "Acquisition journal directory does not exist."
            )

        self.evidence_registry = evidence_registry
        self.quarantine_registry = quarantine_registry
        self.custody_ledger = custody_ledger
        self.acquisition_journal = acquisition_journal
        self.acquisition_manifest_store = acquisition_manifest_store
        self.vault_path = vault_path
        self.transaction_lock = AcquisitionTransactionLock(vault_path)

    def find_unmatched_manifests(self) -> list[dict]:
        """
        Find valid manifests without corresponding journal operations.

        This method is read-only. An unmatched manifest is a
        reconciliation candidate, not proof of acquisition failure.
        """
        with self.transaction_lock.locked():
            manifests = self.acquisition_manifest_store.list_all()
            operations = self.acquisition_journal.list_operations()

            journal_operation_ids = {
                operation["operation_id"]
                for operation in operations
            }

            return [
                dict(manifest)
                for manifest in manifests
                if manifest["operation_id"] not in journal_operation_ids
            ]


    def find_orphaned_journal_operations(self) -> list[dict]:
        """
        Find journal operations without corresponding manifests.

        This method is read-only. An orphaned journal operation is a
        reconciliation candidate, not proof of acquisition failure.
        """
        with self.transaction_lock.locked():
            manifests = self.acquisition_manifest_store.list_all()
            operations = self.acquisition_journal.list_operations()

            manifest_operation_ids = {
                manifest["operation_id"]
                for manifest in manifests
            }

            return [
                dict(operation)
                for operation in operations
                if operation["operation_id"] not in manifest_operation_ids
            ]

    def _validate_request(
        self,
        source_path: Path,
        source: str,
        collected_by: str,
        description: str,
    ) -> Path:
        """Validate an evidence acquisition request."""

        if not isinstance(source_path, Path):
            raise EvidenceAcquisitionError(
                "Source path must be a pathlib.Path."
            )

        for field_name, value in (
            ("Source", source),
            ("Collected by", collected_by),
            ("Description", description),
        ):
            if not isinstance(value, str) or not value.strip():
                raise EvidenceAcquisitionError(
                    f"{field_name} must be a non-empty string."
                )

        if source_path.is_symlink():
            raise EvidenceAcquisitionError(
                "Symbolic link sources are not permitted."
            )

        try:
            resolved_path = source_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise EvidenceAcquisitionError(
                "Source file does not exist or cannot be resolved."
            ) from exc

        if not resolved_path.is_file():
            raise EvidenceAcquisitionError(
                "Source must be a regular file."
            )

        try:
            resolved_path.relative_to(self.vault_path)
        except ValueError:
            pass
        else:
            raise EvidenceAcquisitionError(
                "Source file cannot be inside the evidence vault."
            )

        filename = resolved_path.name

        if (
            not filename
            or filename in {".", ".."}
            or "\x00" in filename
            or "/" in filename
            or "\\" in filename
        ):
            raise EvidenceAcquisitionError(
                "Source filename is unsafe."
            )

        return resolved_path

    @staticmethod
    def _incomplete_result(
        original_path: Path,
        stage: str,
        message: str,
        stored_path: Path | None = None,
        evidence_id: str | None = None,
        quarantine_id: UUID | None = None,
        original_sha256: str | None = None,
        stored_sha256: str | None = None,
    ) -> EvidenceAcquisitionResult:
        """Build a result describing an incomplete acquisition."""

        return EvidenceAcquisitionResult(
            outcome=AcquisitionOutcome.INCOMPLETE,
            original_path=original_path,
            stored_path=stored_path,
            evidence_id=evidence_id,
            quarantine_id=quarantine_id,
            original_sha256=original_sha256,
            stored_sha256=stored_sha256,
            stage=stage,
            message=message,
        )

    def _create_object_directory(
        self,
        evidence_id: str,
    ) -> Path:
        """Create a new evidence object directory without overwriting."""

        object_directory = self.objects_path / evidence_id
        object_directory.mkdir(exist_ok=False)

        return object_directory

    def _move_to_quarantine(
        self,
        stored_path: Path,
    ) -> tuple[UUID, Path]:
        """Move a stored evidence copy into a unique quarantine directory."""

        quarantine_id = uuid4()

        quarantine_directory = (
            self.vault_path
            / "quarantine"
            / "objects"
            / str(quarantine_id)
        )

        quarantine_directory.mkdir(exist_ok=False)

        quarantined_path = quarantine_directory / stored_path.name

        stored_path.replace(quarantined_path)

        return quarantine_id, quarantined_path

    @staticmethod
    def _copy_source(
        source_path: Path,
        stored_path: Path,
    ) -> None:
        """Copy source evidence while preserving filesystem metadata."""

        shutil.copy2(source_path, stored_path)

    @staticmethod
    def _hash_file(file_path: Path) -> str:
        """Calculate the SHA-256 digest of an evidence file."""

        return calculate_sha256(file_path)

    @staticmethod
    def _source_is_stable(
        initial_sha256: str,
        final_sha256: str,
    ) -> bool:
        """Determine whether the source remained unchanged during acquisition."""

        return initial_sha256 == final_sha256


    def acquire(
        self,
        source_path: Path,
        source: str,
        collected_by: str,
        description: str,
    ) -> EvidenceAcquisitionResult:
        """Acquire, verify and register a source evidence file."""

        resolved_path = self._validate_request(
            source_path,
            source,
            collected_by,
            description,
        )

        operation_id = str(uuid4())
        evidence_id = f"EVD-{uuid4()}"
        custody_event_id = uuid4()
        filename = resolved_path.name

        with self.transaction_lock.locked():
            manifest = self.acquisition_manifest_store.create(
                {
                    "operation_id": operation_id,
                    "evidence_id": evidence_id,
                    "source_path": str(resolved_path),
                    "filename": filename,
                    "source": source,
                    "collected_by": collected_by,
                    "description": description,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "expected_object_path": (
                        f"objects/{evidence_id}/{filename}"
                    ),
                    "custody_event_id": str(custody_event_id),
                }
            )

            self.acquisition_journal.append_event(
                operation_id,
                "STARTED",
                collected_by,
                {
                    "source_filename": filename,
                    "manifest_hash": manifest["manifest_hash"],
                },
            )
        def stage_started(stage: str) -> None:
            self.acquisition_journal.append_event(
                operation_id,
                "STAGE_STARTED",
                collected_by,
                {"stage": stage},
            )

        def stage_completed(stage: str) -> None:
            self.acquisition_journal.append_event(
                operation_id,
                "STAGE_COMPLETED",
                collected_by,
                {
                    "stage": stage,
                    "result": "SUCCESS",
                },
            )


        # Stage 1: Fingerprint the original source.
        stage_started("SOURCE_HASH")

        try:
            original_sha256 = self._hash_file(resolved_path)
        except EvidenceIntegrityError:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "SOURCE_HASH",
                    "error_type": "EvidenceIntegrityError",
                    "error_code": "SOURCE_HASH_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "SOURCE_HASH",
                    "reason_code": "SOURCE_HASH_UNAVAILABLE",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="SOURCE_HASH",
                message=(
                    "Could not calculate the original "
                    "source fingerprint."
                ),
            )

        stage_completed("SOURCE_HASH")



        # Stage 2: Create a unique evidence object directory.
        stage_started("CREATE_OBJECT")

        try:
            object_directory = self._create_object_directory(
                evidence_id
            )
        except OSError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "CREATE_OBJECT",
                    "error_type": type(exc).__name__,
                    "error_code": "OBJECT_CREATION_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "CREATE_OBJECT",
                    "reason_code": "OBJECT_CREATION_UNCERTAIN",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="CREATE_OBJECT",
                message=(
                    "Could not safely create the evidence "
                    "object directory. Manual reconciliation "
                    "is required."
                ),
            )

        stored_path = object_directory / filename

        stage_completed("CREATE_OBJECT")



        # Stage 3: Copy the source into the evidence vault.
        stage_started("COPY")

        try:
            self._copy_source(
                resolved_path,
                stored_path,
            )
        except OSError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "COPY",
                    "error_type": type(exc).__name__,
                    "error_code": "COPY_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "COPY",
                    "reason_code": "PARTIAL_COPY_UNCERTAIN",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="COPY",
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                message=(
                    "Evidence copying failed. The destination "
                    "may contain a partial copy and requires "
                    "manual reconciliation."
                ),
            )

        stage_completed("COPY")


        # Stage 4: Verify both the stored copy and original source.
        stage_started("INTEGRITY_CHECK")

        try:
            stored_sha256 = self._hash_file(stored_path)
        except EvidenceIntegrityError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "INTEGRITY_CHECK",
                    "error_type": type(exc).__name__,
                    "error_code": "STORED_HASH_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "INTEGRITY_CHECK",
                    "reason_code": "STORED_HASH_UNAVAILABLE",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="INTEGRITY_CHECK",
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=None,
                message=(
                    "The stored evidence could not be hashed. "
                    "The object has been preserved for manual reconciliation."
                ),
            )

        try:
            final_source_sha256 = self._hash_file(resolved_path)
        except EvidenceIntegrityError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "INTEGRITY_CHECK",
                    "error_type": type(exc).__name__,
                    "error_code": "SOURCE_RECHECK_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "INTEGRITY_CHECK",
                    "reason_code": "SOURCE_RECHECK_UNAVAILABLE",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="INTEGRITY_CHECK",
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
                message=(
                    "The original source could not be rechecked. "
                    "The stored object has been preserved for manual "
                    "reconciliation."
                ),
            )

        integrity_result = (
            "MATCH"
            if original_sha256 == stored_sha256
            else "MISMATCH"
        )

        self.acquisition_journal.append_event(
            operation_id,
            "INTEGRITY_VERIFIED",
            collected_by,
            {
                "original_sha256": original_sha256,
                "stored_sha256": stored_sha256,
                "result": integrity_result,
            },
        )

        stage_completed("INTEGRITY_CHECK")


        # A changing source cannot be classified as a copy-only mismatch.
        if not self._source_is_stable(
            original_sha256,
            final_source_sha256,
        ):
            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "INTEGRITY_CHECK",
                    "reason_code": "SOURCE_CHANGED",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="INTEGRITY_CHECK",
                message=(
                    "The source changed during acquisition. "
                    "The copied object has been preserved for review."
                ),
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
            )

        # The source is stable, but its copied object differs.
        if original_sha256 != stored_sha256:
            stage_started("QUARANTINE_MOVE")

            try:
                quarantine_id, quarantined_path = (
                    self._move_to_quarantine(stored_path)
                )

            except OSError:
                self.acquisition_journal.append_event(
                    operation_id,
                    "FAILURE_RECORDED",
                    collected_by,
                    {
                        "stage": "QUARANTINE_MOVE",
                        "error_type": "OSError",
                        "error_code": "QUARANTINE_MOVE_FAILED",
                    },
                )

                self.acquisition_journal.append_event(
                    operation_id,
                    "RECONCILIATION_REQUIRED",
                    collected_by,
                    {
                        "stage": "QUARANTINE_MOVE",
                        "reason_code": "QUARANTINE_MOVE_UNCERTAIN",
                    },
                )

                return self._incomplete_result(
                    original_path=resolved_path,
                    stage="QUARANTINE_MOVE",
                    message=(
                        "Moving the evidence copy into quarantine failed. "
                        "The stored object has been preserved, but its state "
                        "requires reconciliation."
                    ),
                    stored_path=stored_path,
                    evidence_id=evidence_id,
                    original_sha256=original_sha256,
                    stored_sha256=stored_sha256,
                )

            stage_completed("QUARANTINE_MOVE")

            # Verify that moving the object did not change its contents.
            stage_started("QUARANTINE_VERIFY")

            if not quarantined_path.is_file():
                self.acquisition_journal.append_event(
                    operation_id,
                    "RECONCILIATION_REQUIRED",
                    collected_by,
                    {
                        "stage": "QUARANTINE_VERIFY",
                        "reason_code": "QUARANTINE_OBJECT_MISSING",
                    },
                )

                return self._incomplete_result(
                    original_path=resolved_path,
                    stage="QUARANTINE_VERIFY",
                    message=(
                        "The quarantined object is missing. "
                        "Its last known fingerprint has been preserved "
                        "for reconciliation."
                    ),
                    stored_path=quarantined_path,
                    evidence_id=evidence_id,
                    quarantine_id=quarantine_id,
                    original_sha256=original_sha256,
                    stored_sha256=stored_sha256,
                )

            quarantined_sha256 = self._hash_file(quarantined_path)

            if (
                quarantined_sha256 != stored_sha256
                or quarantined_sha256 == original_sha256
            ):
                self.acquisition_journal.append_event(
                    operation_id,
                    "RECONCILIATION_REQUIRED",
                    collected_by,
                    {
                        "stage": "QUARANTINE_VERIFY",
                        "reason_code": "QUARANTINE_VERIFICATION_FAILED",
                    },
                )

                return self._incomplete_result(
                    original_path=resolved_path,
                    stage="QUARANTINE_VERIFY",
                    message=(
                        "Quarantine verification failed. "
                        "The moved object has been preserved for reconciliation."
                    ),
                    stored_path=quarantined_path,
                    evidence_id=evidence_id,
                    quarantine_id=quarantine_id,
                    original_sha256=original_sha256,
                    stored_sha256=quarantined_sha256,
                )

            stage_completed("QUARANTINE_VERIFY")
            # Register the mismatch and its audit history.
            stage_started("REGISTER_QUARANTINE")

            quarantine_record = {
                "quarantine_id": str(quarantine_id),
                "evidence_id": evidence_id,
                "filename": filename,
                "quarantined_path": (
                    f"quarantine/objects/{quarantine_id}/{filename}"
                ),
                "original_sha256": original_sha256,
                "stored_sha256": quarantined_sha256,
                "integrity_result": "MISMATCH",
                "reason": (
                    "The source remained stable, but the copied "
                    "evidence had a different SHA-256 fingerprint."
                ),
                "quarantined_at": datetime.now(
                    timezone.utc
                ).isoformat(),
                "status": "PENDING_REVIEW",
                "review_history": [],
            }

            try:
                self.quarantine_registry.register(quarantine_record)

            except QuarantineRegistryError:
                self.acquisition_journal.append_event(
                    operation_id,
                    "FAILURE_RECORDED",
                    collected_by,
                    {
                        "stage": "REGISTER_QUARANTINE",
                        "error_type": "QuarantineRegistryError",
                        "error_code": "QUARANTINE_REGISTRATION_FAILED",
                    },
                )

                self.acquisition_journal.append_event(
                    operation_id,
                    "RECONCILIATION_REQUIRED",
                    collected_by,
                    {
                        "stage": "REGISTER_QUARANTINE",
                        "reason_code": "QUARANTINE_REGISTRATION_UNCERTAIN",
                    },
                )

                return self._incomplete_result(
                    original_path=resolved_path,
                    stage="REGISTER_QUARANTINE",
                    message=(
                        "Quarantine registration failed. The quarantined object "
                        "has been preserved, but its registry and audit state "
                        "require reconciliation."
                    ),
                    stored_path=quarantined_path,
                    evidence_id=evidence_id,
                    quarantine_id=quarantine_id,
                    original_sha256=original_sha256,
                    stored_sha256=quarantined_sha256,
                )

            stage_completed("REGISTER_QUARANTINE")

            # get_by_id verifies registry and audit consistency.
            stage_started("VERIFY_QUARANTINE")

            verified_record = self.quarantine_registry.get_by_id(
                str(quarantine_id)
            )

            quarantine_verified = (
                verified_record is not None
                and all(
                    verified_record.get(field) == value
                    for field, value in quarantine_record.items()
                )
                and quarantined_path.is_file()
                and self._hash_file(quarantined_path)
                == quarantined_sha256
            )

            if not quarantine_verified:
                self.acquisition_journal.append_event(
                    operation_id,
                    "RECONCILIATION_REQUIRED",
                    collected_by,
                    {
                        "stage": "VERIFY_QUARANTINE",
                        "reason_code": "QUARANTINE_VERIFICATION_FAILED",
                    },
                )

                return self._incomplete_result(
                    original_path=resolved_path,
                    stage="VERIFY_QUARANTINE",
                    message=(
                        "Quarantine registry or audit verification failed. "
                        "The object has been preserved for reconciliation."
                    ),
                    stored_path=quarantined_path,
                    evidence_id=evidence_id,
                    original_sha256=original_sha256,
                    stored_sha256=quarantined_sha256,
                )

            stage_completed("VERIFY_QUARANTINE")

            # Only declare quarantine after the object and its audit record
            # have both been verified.
            self.acquisition_journal.append_event(
                operation_id,
                "QUARANTINED",
                collected_by,
                {
                    "evidence_id": evidence_id,
                    "quarantine_id": str(quarantine_id),
                },
            )

            return EvidenceAcquisitionResult(
                outcome=AcquisitionOutcome.QUARANTINED,
                original_path=resolved_path,
                stored_path=quarantined_path,
                evidence_id=evidence_id,
                quarantine_id=quarantine_id,
                original_sha256=original_sha256,
                stored_sha256=quarantined_sha256,
                stage="QUARANTINED",
                message=(
                    "The source remained stable, but its copied object "
                    "failed integrity verification and was quarantined."
                ),
            )


        # Stage 5: Register the verified evidence metadata.
        stage_started("REGISTER_EVIDENCE")

        collected_at = datetime.now(timezone.utc).isoformat()

        relative_stored_path = "/".join(
            ("objects", evidence_id, filename)
        )

        evidence_record = {
            "evidence_id": evidence_id,
            "filename": filename,
            "stored_path": relative_stored_path,
            "sha256": stored_sha256,
            "collected_at": collected_at,
            "source": source,
            "collected_by": collected_by,
            "description": description,
        }

        try:
            self.evidence_registry.register(evidence_record)

        except EvidenceRegistryError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "REGISTER_EVIDENCE",
                    "error_type": type(exc).__name__,
                    "error_code": "EVIDENCE_REGISTRATION_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "REGISTER_EVIDENCE",
                    "reason_code": "REGISTRATION_OUTCOME_UNCERTAIN",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
                stage="REGISTER_EVIDENCE",
                message=(
                    "Evidence registration reported an error. "
                    "The evidence object and registry state require "
                    "reconciliation before acquisition can continue."
                ),
            )

        stage_completed("REGISTER_EVIDENCE")

        # Stage 6: Record the initial custody event.
        stage_started("RECORD_CUSTODY")

        custody_event = CustodyEvent(
            event_id=custody_event_id,
            evidence_id=evidence_id,
            timestamp=datetime.now(timezone.utc),
            actor=collected_by,
            action=CustodyAction.COLLECTED,
            details="Evidence acquired and registered.",
        )

        try:
            self.custody_ledger.record_event(custody_event)

        except EvidenceCustodyError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "RECORD_CUSTODY",
                    "error_type": type(exc).__name__,
                    "error_code": "CUSTODY_RECORDING_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "RECORD_CUSTODY",
                    "reason_code": "CUSTODY_RECORDING_OUTCOME_UNCERTAIN",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
                stage="RECORD_CUSTODY",
                message=(
                    "Custody recording reported an error. "
                    "The custody ledger may already contain the event. "
                    "Reconciliation is required before acquisition can continue."
                ),
            )

        stage_completed("RECORD_CUSTODY")

        # Stage 7: Independently verify the persisted records and object.
        stage_started("VERIFY_PERSISTENCE")

        try:
            registered_record = self.evidence_registry.get_by_id(
                evidence_id
            )
        except EvidenceRegistryError as exc:
            self.acquisition_journal.append_event(
                operation_id,
                "FAILURE_RECORDED",
                collected_by,
                {
                    "stage": "VERIFY_PERSISTENCE",
                    "error_type": type(exc).__name__,
                    "error_code": "REGISTRY_VERIFICATION_FAILED",
                },
            )

            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "VERIFY_PERSISTENCE",
                    "reason_code": "REGISTRY_VERIFICATION_UNAVAILABLE",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="VERIFY_PERSISTENCE",
                message=(
                    "Evidence registry verification failed. "
                    "The acquired object has been preserved for review."
                ),
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
            )

        verified_events = self.custody_ledger.get_events(
            evidence_id
        )

        verified_stored_sha256 = self._hash_file(stored_path)

        registry_verified = (
            registered_record is not None
            and registered_record == evidence_record
        )

        custody_verified = any(
            event.event_id == custody_event.event_id
            and event.action == CustodyAction.COLLECTED
            for event in verified_events
        )

        storage_verified = (
            verified_stored_sha256 == stored_sha256
        )

        if not (
            registry_verified
            and custody_verified
            and storage_verified
        ):
            self.acquisition_journal.append_event(
                operation_id,
                "RECONCILIATION_REQUIRED",
                collected_by,
                {
                    "stage": "VERIFY_PERSISTENCE",
                    "reason_code": "VERIFICATION_FAILED",
                },
            )

            return self._incomplete_result(
                original_path=resolved_path,
                stage="VERIFY_PERSISTENCE",
                message=(
                    "Evidence persistence verification failed. "
                    "The acquired object has been preserved for review."
                ),
                stored_path=stored_path,
                evidence_id=evidence_id,
                original_sha256=original_sha256,
                stored_sha256=stored_sha256,
            )

        stage_completed("VERIFY_PERSISTENCE")

        # Stage 8: Mark the operation complete only after verification.
        self.acquisition_journal.append_event(
            operation_id,
            "COMPLETED",
            collected_by,
            {"evidence_id": evidence_id},
        )

        return EvidenceAcquisitionResult(
            outcome=AcquisitionOutcome.ACQUIRED,
            original_path=resolved_path,
            stored_path=stored_path,
            evidence_id=evidence_id,
            quarantine_id=None,
            original_sha256=original_sha256,
            stored_sha256=stored_sha256,
            stage="COMPLETED",
            message="Evidence acquired and verified successfully.",
        )
