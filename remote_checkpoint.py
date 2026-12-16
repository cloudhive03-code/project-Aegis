
import copy
import hashlib
import json
import re

from threading import RLock
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


GENESIS_HASH = "0" * 64

HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")

IDENTIFIER_PATTERN = re.compile(
    r"^[A-Za-z0-9._-]{1,128}$"
)

MAX_EVENTS_PER_SUBMISSION = 1_000
MAX_REQUEST_BYTES = 128 * 1024
MAX_SEQUENCE_NUMBER = (2**64) - 1


class RemoteCheckpointError(Exception):
    """Raised when a remote checkpoint operation is rejected."""


def verify_signed_receipt(
    receipt: dict,
    public_key_bytes: bytes,
) -> bool:
    """Verify receipt structure, integrity, and Ed25519 signature."""

    if (
        type(receipt) is not dict
        or type(public_key_bytes) is not bytes
        or len(public_key_bytes) != 32
        or any(type(key) is not str for key in receipt)
    ):
        return False

    required_fields = {
        "protocol_version",
        "vault_id",
        "remote_sequence",
        "anchored_event_sequence",
        "anchored_event_hash",
        "previous_receipt_hash",
        "receipt_id",
        "submission_id",
        "signature",
        "receipt_hash",
    }

    if set(receipt) != required_fields:
        return False

    # Require standard JSON-compatible primitive types.
    if any(
        type(receipt[field]) is not str
        for field in (
            "protocol_version",
            "vault_id",
            "anchored_event_hash",
            "previous_receipt_hash",
            "receipt_id",
            "submission_id",
            "signature",
            "receipt_hash",
        )
    ):
        return False

    if any(
        type(receipt[field]) is not int
        for field in (
            "remote_sequence",
            "anchored_event_sequence",
        )
    ):
        return False

    # Validate the protocol version.
    if receipt["protocol_version"] != "1.0":
        return False

    # Validate identifiers.
    if (
        not RemoteCheckpointSimulator._validate_identifier(
            receipt["vault_id"]
        )
        or not RemoteCheckpointSimulator._validate_identifier(
            receipt["submission_id"]
        )
    ):
        return False

    # Validate sequence numbers against the uint64 boundary.
    for field in (
        "remote_sequence",
        "anchored_event_sequence",
    ):
        value = receipt[field]

        if not 1 <= value <= MAX_SEQUENCE_NUMBER:
            return False

    # Validate event and previous receipt hashes.
    for field in (
        "anchored_event_hash",
        "previous_receipt_hash",
    ):
        if not RemoteCheckpointSimulator._validate_hash(
            receipt[field]
        ):
            return False

    # Validate the canonical UUID representation.
    receipt_id = receipt["receipt_id"]

    try:
        if str(UUID(receipt_id)) != receipt_id:
            return False
    except (ValueError, TypeError, AttributeError):
        return False

    # Validate signature and receipt fingerprint formats.
    signature = receipt["signature"]
    receipt_hash = receipt["receipt_hash"]

    if (
        re.fullmatch(r"[a-f0-9]{128}", signature) is None
        or not RemoteCheckpointSimulator._validate_hash(
            receipt_hash
        )
    ):
        return False

    # Reconstruct the exact data covered by the signature.
    signed_fields = {
        key: value
        for key, value in receipt.items()
        if key not in {"signature", "receipt_hash"}
    }

    receipt_data = {
        key: value
        for key, value in receipt.items()
        if key != "receipt_hash"
    }

    try:
        expected_hash = hashlib.sha256(
            RemoteCheckpointSimulator._canonical_json(
                receipt_data
            )
        ).hexdigest()

        if receipt_hash != expected_hash:
            return False

        public_key = Ed25519PublicKey.from_public_bytes(
            public_key_bytes
        )

        public_key.verify(
            bytes.fromhex(signature),
            RemoteCheckpointSimulator._canonical_json(
                signed_fields
            ),
        )

        return True

    except (
        InvalidSignature,
        ValueError,
        TypeError,
        RecursionError,
    ):
        return False


class RemoteCheckpointSimulator:
    """In-memory simulator for an independent checkpoint service."""

    def __init__(self):
        self._private_key = Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

        self._lock = RLock()
        self._vaults = {}

    @staticmethod
    def _canonical_json(data: dict) -> bytes:
        """Serialize data deterministically using strict JSON."""

        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    @staticmethod
    def _validate_hash(value: str) -> bool:
        """Check whether a value is a lowercase SHA-256 digest."""

        return (
            isinstance(value, str)
            and HASH_PATTERN.fullmatch(value) is not None
        )

    @staticmethod
    def _validate_identifier(value: str) -> bool:
        """Validate a protocol identifier."""

        return (
            isinstance(value, str)
            and IDENTIFIER_PATTERN.fullmatch(value) is not None
        )

    @staticmethod
    def _validate_submission_structure(request: dict) -> None:
        """Reject unsafe structures and values before copying input."""

        required_fields = {
            "protocol_version",
            "vault_id",
            "submission_id",
            "expected_remote_sequence",
            "expected_remote_hash",
            "events",
        }

        if (
            type(request) is not dict
            or any(type(key) is not str for key in request)
            or set(request) != required_fields
        ):
            raise RemoteCheckpointError(
                "Invalid submission fields."
            )

        # Validate primitive types before deepcopy.
        if (
            type(request["protocol_version"]) is not str
            or type(request["vault_id"]) is not str
            or type(request["submission_id"]) is not str
            or type(request["expected_remote_hash"]) is not str
            or type(request["expected_remote_sequence"]) is not int
        ):
            raise RemoteCheckpointError(
                "Unsupported protocol version."
            )

        expected_sequence = request["expected_remote_sequence"]

        if not 0 <= expected_sequence <= MAX_SEQUENCE_NUMBER:
            raise RemoteCheckpointError(
                "Expected remote sequence is outside the permitted range."
            )

        events = request["events"]

        if type(events) is not list:
            raise RemoteCheckpointError(
                "Submission events must use a standard list."
            )

        if not events:
            raise RemoteCheckpointError(
                "Submission must contain at least one event."
            )

        if len(events) > MAX_EVENTS_PER_SUBMISSION:
            raise RemoteCheckpointError(
                "Submission exceeds the maximum event count."
            )

        event_fields = {
            "sequence",
            "previous_hash",
            "event_hash",
        }

        for event in events:
            if (
                type(event) is not dict
                or any(type(key) is not str for key in event)
                or set(event) != event_fields
            ):
                raise RemoteCheckpointError(
                    "Invalid event metadata."
                )

            if (
                type(event["sequence"]) is not int
                or type(event["previous_hash"]) is not str
                or type(event["event_hash"]) is not str
            ):
                raise RemoteCheckpointError(
                    "Invalid event sequence."
                )

            sequence = event["sequence"]

            if not 1 <= sequence <= MAX_SEQUENCE_NUMBER:
                raise RemoteCheckpointError(
                    "Invalid event sequence."
                )

    @staticmethod
    def _validate_submission(request: dict) -> None:
        """Validate request structure and static field types."""

        required_fields = {
            "protocol_version",
            "vault_id",
            "submission_id",
            "expected_remote_sequence",
            "expected_remote_hash",
            "events",
        }

        if (
            type(request) is not dict
            or any(type(key) is not str for key in request)
            or set(request) != required_fields
        ):
            raise RemoteCheckpointError(
                "Invalid submission fields."
            )

        if (
            type(request["protocol_version"]) is not str
            or request["protocol_version"] != "1.0"
        ):
            raise RemoteCheckpointError(
                "Unsupported protocol version."
            )

        if not RemoteCheckpointSimulator._validate_identifier(
            request["vault_id"]
        ):
            raise RemoteCheckpointError(
                "Invalid vault identifier."
            )

        if not RemoteCheckpointSimulator._validate_identifier(
            request["submission_id"]
        ):
            raise RemoteCheckpointError(
                "Invalid submission identifier."
            )

        expected_sequence = request["expected_remote_sequence"]

        if (
            type(expected_sequence) is not int
            or not 0 <= expected_sequence <= MAX_SEQUENCE_NUMBER
        ):
            raise RemoteCheckpointError(
                "Invalid expected remote sequence."
            )

        if not RemoteCheckpointSimulator._validate_hash(
            request["expected_remote_hash"]
        ):
            raise RemoteCheckpointError(
                "Invalid expected remote hash."
            )

        events = request["events"]

        if type(events) is not list or not events:
            raise RemoteCheckpointError(
                "Submission must contain at least one event."
            )

        event_fields = {
            "sequence",
            "previous_hash",
            "event_hash",
        }

        for event in events:
            if (
                type(event) is not dict
                or any(type(key) is not str for key in event)
                or set(event) != event_fields
            ):
                raise RemoteCheckpointError(
                    "Invalid event metadata."
                )

            sequence = event["sequence"]

            if (
                type(sequence) is not int
                or not 1 <= sequence <= MAX_SEQUENCE_NUMBER
            ):
                raise RemoteCheckpointError(
                    "Invalid event sequence."
                )

            if not RemoteCheckpointSimulator._validate_hash(
                event["previous_hash"]
            ):
                raise RemoteCheckpointError(
                    "Invalid previous event hash."
                )

            if not RemoteCheckpointSimulator._validate_hash(
                event["event_hash"]
            ):
                raise RemoteCheckpointError(
                    "Invalid event hash."
                )

    @staticmethod
    def _new_vault_state() -> dict:
        """Create an uncommitted initial vault state."""

        return {
            "remote_sequence": 0,
            "anchored_event_sequence": 0,
            "anchored_event_hash": GENESIS_HASH,
            "receipts": [],
            "submissions": {},
        }

    def get_public_key(self) -> bytes:
        """Return the public key in raw Ed25519 format."""

        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def get_latest_checkpoint(self, vault_id: str) -> dict:
        """Return the latest authoritative checkpoint."""

        if not self._validate_identifier(vault_id):
            raise RemoteCheckpointError(
                "Invalid vault identifier."
            )

        with self._lock:
            state = self._vaults.get(vault_id)

            if state is None:
                state = self._new_vault_state()

            return {
                "vault_id": vault_id,
                "remote_sequence": state["remote_sequence"],
                "anchored_event_sequence": (
                    state["anchored_event_sequence"]
                ),
                "anchored_event_hash": (
                    state["anchored_event_hash"]
                ),
            }

    def verify_receipt(self, receipt: dict) -> bool:
        """Verify a receipt using the exported public key."""

        return verify_signed_receipt(
            receipt,
            self.get_public_key(),
        )

    def submit_checkpoint(self, submission: dict) -> dict:
        """
        Validate, prepare and atomically commit a checkpoint.

        The caller must not mutate the submission while this method
        is executing. A private deep copy isolates subsequent processing
        from caller-owned data after the copy succeeds.
        """

        # Reject unexpected Python containers before copying.
        self._validate_submission_structure(submission)

        # Create a private working copy.
        # This does not provide an atomic snapshot if the caller
        # concurrently mutates the original submission.
        try:
            request = copy.deepcopy(submission)

        except Exception as exc:
            raise RemoteCheckpointError(
                "Submission cannot be copied safely."
            ) from exc

        # Validate the complete schema before entering the transaction.
        self._validate_submission(request)

        vault_id = request["vault_id"]
        submission_id = request["submission_id"]
        expected_sequence = request["expected_remote_sequence"]
        expected_hash = request["expected_remote_hash"]
        events = request["events"]

        # Calculate the request fingerprint before entering the
        # transaction. This does not modify authoritative state.
        try:
            canonical_request = self._canonical_json(request)

        except (TypeError, ValueError, RecursionError) as exc:
            raise RemoteCheckpointError(
                "Submission cannot be serialized."
            ) from exc

        if len(canonical_request) > MAX_REQUEST_BYTES:
            raise RemoteCheckpointError(
                "Submission exceeds the maximum request size."
            )

        request_hash = hashlib.sha256(
            canonical_request
        ).hexdigest()

        with self._lock:

            # Unknown vaults receive temporary genesis state.
            # They are not inserted into _vaults yet.
            state = self._vaults.get(vault_id)

            if state is None:
                state = self._new_vault_state()

            # Idempotency must be checked before stale checkpoint
            # validation.
            previous_submission = state["submissions"].get(
                submission_id
            )

            if previous_submission is not None:

                if (
                    previous_submission["request_hash"]
                    != request_hash
                ):
                    raise RemoteCheckpointError(
                        "Submission identifier was already used "
                        "with different content."
                    )

                return copy.deepcopy(
                    previous_submission["receipt"]
                )

            # Reject submissions based on stale remote state.
            if (
                expected_sequence != state["remote_sequence"]
                or expected_hash != state["anchored_event_hash"]
            ):
                raise RemoteCheckpointError(
                    "Submission conflicts with the latest "
                    "remote checkpoint."
                )

            previous_sequence = state[
                "anchored_event_sequence"
            ]

            previous_hash = state["anchored_event_hash"]

            # Validate the complete incoming event sequence
            # against the current authoritative checkpoint.
            for event in events:

                sequence = event["sequence"]

                if sequence != previous_sequence + 1:
                    raise RemoteCheckpointError(
                        "Event sequence is discontinuous."
                    )

                if event["previous_hash"] != previous_hash:
                    raise RemoteCheckpointError(
                        "Event hash chain is broken."
                    )

                previous_sequence = sequence
                previous_hash = event["event_hash"]

            # Prevent the remote receipt counter exceeding uint64.
            if state["remote_sequence"] >= MAX_SEQUENCE_NUMBER:
                raise RemoteCheckpointError(
                    "Remote checkpoint sequence limit reached."
                )

            # Prepare the receipt without changing current state.
            next_remote_sequence = state["remote_sequence"] + 1

            receipt_fields = {
                "protocol_version": "1.0",
                "vault_id": vault_id,
                "remote_sequence": next_remote_sequence,
                "anchored_event_sequence": previous_sequence,
                "anchored_event_hash": previous_hash,
                "previous_receipt_hash": (
                    state["receipts"][-1]["receipt_hash"]
                    if state["receipts"]
                    else GENESIS_HASH
                ),
                "receipt_id": str(uuid4()),
                "submission_id": submission_id,
            }

            # Sign the canonical receipt fields.
            try:
                signature = self._private_key.sign(
                    self._canonical_json(receipt_fields)
                ).hex()

            except Exception as exc:
                raise RemoteCheckpointError(
                    "Unable to sign checkpoint receipt."
                ) from exc

            receipt = {
                **receipt_fields,
                "signature": signature,
            }

            receipt["receipt_hash"] = hashlib.sha256(
                self._canonical_json(receipt)
            ).hexdigest()

            # Prepare the complete replacement state.
            # No existing state objects are mutated here.
            new_state = {
                "remote_sequence": next_remote_sequence,
                "anchored_event_sequence": previous_sequence,
                "anchored_event_hash": previous_hash,
                "receipts": [
                    *state["receipts"],
                    copy.deepcopy(receipt),
                ],
                "submissions": {
                    **state["submissions"],
                    submission_id: {
                        "request_hash": request_hash,
                        "receipt": copy.deepcopy(receipt),
                    },
                },
            }

            # Single authoritative state replacement.
            # This is the in-memory commit boundary.
            self._vaults[vault_id] = new_state

            return copy.deepcopy(receipt)
