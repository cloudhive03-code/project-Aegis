
import copy

import hashlib
import pytest
from threading import Barrier

from concurrent.futures import ThreadPoolExecutor
from remote_checkpoint import (
    GENESIS_HASH,
    MAX_EVENTS_PER_SUBMISSION,
    MAX_REQUEST_BYTES,
    MAX_SEQUENCE_NUMBER,
    RemoteCheckpointError,
    RemoteCheckpointSimulator,
    verify_signed_receipt,
)


@pytest.fixture
def simulator():
    return RemoteCheckpointSimulator()


@pytest.fixture
def initial_submission():
    return {
        "protocol_version": "1.0",
        "vault_id": "test-vault",
        "submission_id": "submission-001",
        "expected_remote_sequence": 0,
        "expected_remote_hash": GENESIS_HASH,
        "events": [
            {
                "sequence": 1,
                "previous_hash": GENESIS_HASH,
                "event_hash": "a" * 64,
            },
            {
                "sequence": 2,
                "previous_hash": "a" * 64,
                "event_hash": "b" * 64,
            },
        ],
    }


def test_accepts_valid_initial_checkpoint(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    assert receipt["remote_sequence"] == 1
    assert receipt["anchored_event_sequence"] == 2
    assert receipt["anchored_event_hash"] == "b" * 64

    assert simulator.verify_receipt(receipt)

    assert verify_signed_receipt(
        receipt,
        simulator.get_public_key(),
    )


def test_rejects_broken_hash_link(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    submission["events"][1]["previous_hash"] = "c" * 64

    with pytest.raises(
        RemoteCheckpointError,
        match="hash chain is broken",
    ):
        simulator.submit_checkpoint(submission)

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 0
    assert checkpoint["anchored_event_sequence"] == 0
    assert checkpoint["anchored_event_hash"] == GENESIS_HASH


def test_rejects_missing_event_sequence(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    submission["events"][1]["sequence"] = 3

    with pytest.raises(
        RemoteCheckpointError,
        match="sequence is discontinuous",
    ):
        simulator.submit_checkpoint(submission)

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 0


def test_rejects_tampered_receipt(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    tampered_receipt = copy.deepcopy(receipt)

    tampered_receipt["anchored_event_hash"] = "c" * 64

    assert not verify_signed_receipt(
        tampered_receipt,
        simulator.get_public_key(),
    )


def test_identical_submission_retry_returns_original_receipt(
    simulator,
    initial_submission,
):
    first_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    retry_receipt = simulator.submit_checkpoint(
        copy.deepcopy(initial_submission)
    )

    assert retry_receipt == first_receipt

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 1
    assert checkpoint["anchored_event_sequence"] == 2


def test_reused_submission_id_with_different_content_is_rejected(
    simulator,
    initial_submission,
):
    simulator.submit_checkpoint(initial_submission)

    conflicting_submission = copy.deepcopy(
        initial_submission
    )

    conflicting_submission["events"][1]["event_hash"] = (
        "c" * 64
    )

    with pytest.raises(
        RemoteCheckpointError,
        match="(?i)submission identifier",
    ):
        simulator.submit_checkpoint(conflicting_submission)

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 1
    assert checkpoint["anchored_event_hash"] == "b" * 64


def test_concurrent_identical_submissions_return_same_receipt(
    simulator,
    initial_submission,
):
    worker_count = 2
    barrier = Barrier(worker_count)

    def submit():
        barrier.wait(timeout=5)

        return simulator.submit_checkpoint(
            copy.deepcopy(initial_submission)
        )

    with ThreadPoolExecutor(
        max_workers=worker_count
    ) as executor:
        futures = [
            executor.submit(submit)
            for _ in range(worker_count)
        ]

        receipts = [
            future.result(timeout=10)
            for future in futures
        ]

    assert receipts[0] == receipts[1]

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 1
    assert checkpoint["anchored_event_sequence"] == 2
    assert checkpoint["anchored_event_hash"] == "b" * 64

    assert len(
        simulator._vaults["test-vault"]["receipts"]
    ) == 1

    assert len(
        simulator._vaults["test-vault"]["submissions"]
    ) == 1


def test_concurrent_checkpoint_reads_during_submission(
    simulator,
    initial_submission,
):
    first_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    second_submission = {
        "protocol_version": "1.0",
        "vault_id": "test-vault",
        "submission_id": "concurrent-read-write-002",
        "expected_remote_sequence": 1,
        "expected_remote_hash": first_receipt[
            "anchored_event_hash"
        ],
        "events": [
            {
                "sequence": 3,
                "previous_hash": first_receipt[
                    "anchored_event_hash"
                ],
                "event_hash": "c" * 64,
            }
        ],
    }

    worker_count = 5
    barrier = Barrier(worker_count)

    def read_checkpoints():
        barrier.wait(timeout=5)

        return [
            simulator.get_latest_checkpoint("test-vault")
            for _ in range(50)
        ]

    def write_checkpoint():
        barrier.wait(timeout=5)

        return simulator.submit_checkpoint(
            second_submission
        )

    with ThreadPoolExecutor(
        max_workers=worker_count
    ) as executor:
        readers = [
            executor.submit(read_checkpoints)
            for _ in range(worker_count - 1)
        ]

        writer = executor.submit(write_checkpoint)

        receipt = writer.result(timeout=10)

        snapshots = [
            snapshot
            for future in readers
            for snapshot in future.result(timeout=10)
        ]

    assert receipt["remote_sequence"] == 2
    assert receipt["anchored_event_sequence"] == 3
    assert receipt["anchored_event_hash"] == "c" * 64

    assert len(snapshots) == 200

    for snapshot in snapshots:
        assert snapshot["remote_sequence"] in (1, 2)

        if snapshot["remote_sequence"] == 1:
            assert snapshot["anchored_event_sequence"] == 2
            assert snapshot["anchored_event_hash"] == "b" * 64

        else:
            assert snapshot["anchored_event_sequence"] == 3
            assert snapshot["anchored_event_hash"] == "c" * 64

    final_checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert final_checkpoint["remote_sequence"] == 2
    assert final_checkpoint["anchored_event_sequence"] == 3
    assert final_checkpoint["anchored_event_hash"] == "c" * 64


def test_concurrent_submissions_only_advance_checkpoint_once(
    simulator,
    initial_submission,
):
    first_submission = copy.deepcopy(initial_submission)
    first_submission["submission_id"] = "concurrent-001"

    second_submission = copy.deepcopy(initial_submission)
    second_submission["submission_id"] = "concurrent-002"

    submissions = [
        first_submission,
        second_submission,
    ]

    def submit(submission):
        try:
            return simulator.submit_checkpoint(submission)
        except RemoteCheckpointError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(submit, submissions)
        )

    successful = [
        result
        for result in results
        if isinstance(result, dict)
    ]

    rejected = [
        result
        for result in results
        if isinstance(result, RemoteCheckpointError)
    ]

    assert len(successful) == 1
    assert len(rejected) == 1

    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 1
    assert checkpoint["anchored_event_sequence"] == 2


def test_mutating_returned_receipt_does_not_modify_stored_receipt(
    simulator,
    initial_submission,
):
    original_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    expected_receipt = copy.deepcopy(original_receipt)

    # Simulate a caller modifying the returned receipt.
    original_receipt["anchored_event_hash"] = "c" * 64
    original_receipt["signature"] = "00" * 64

    # Retry the identical submission.
    retried_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    assert retried_receipt == expected_receipt

    assert simulator.verify_receipt(
        retried_receipt
    )

def test_invalid_initial_submission_does_not_create_vault(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["vault_id"] = "uncommitted-vault"

    # Break the hash chain deliberately.
    submission["events"][1]["previous_hash"] = "c" * 64

    with pytest.raises(
        RemoteCheckpointError,
        match="hash chain is broken",
    ):
        simulator.submit_checkpoint(submission)

    # The failed submission must not create persistent simulator state.
    assert "uncommitted-vault" not in simulator._vaults

    # A read must still return the genesis checkpoint.
    checkpoint = simulator.get_latest_checkpoint(
        "uncommitted-vault"
    )

    assert checkpoint["remote_sequence"] == 0
    assert checkpoint["anchored_event_sequence"] == 0
    assert checkpoint["anchored_event_hash"] == GENESIS_HASH

    # Reading an unknown vault must not create it either.
    assert "uncommitted-vault" not in simulator._vaults

def test_signing_failure_does_not_commit_checkpoint(
    simulator,
    initial_submission,
    monkeypatch,
):
    # Establish an existing, valid checkpoint.
    first_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    submission = copy.deepcopy(initial_submission)
    submission["submission_id"] = "submission-002"
    submission["expected_remote_sequence"] = (
        first_receipt["remote_sequence"]
    )
    submission["expected_remote_hash"] = (
        first_receipt["anchored_event_hash"]
    )

    submission["events"] = [
        {
            "sequence": 3,
            "previous_hash": first_receipt["anchored_event_hash"],
            "event_hash": "c" * 64,
        }
    ]

    def fail_signing(self, data):
        raise RuntimeError("Simulated signing failure")

    private_key_type = type(simulator._private_key)

    monkeypatch.setattr(
        private_key_type,
        "sign",
        fail_signing,
    )

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    # The original checkpoint must remain unchanged.
    checkpoint = simulator.get_latest_checkpoint(
        "test-vault"
    )

    assert checkpoint["remote_sequence"] == 1
    assert checkpoint["anchored_event_sequence"] == 2
    assert checkpoint["anchored_event_hash"] == "b" * 64

    # The failed submission must not have been recorded.
    assert "submission-002" not in simulator._vaults[
        "test-vault"
    ]["submissions"]

    # Restore signing and retry the same request.
    monkeypatch.undo()

    retry_receipt = simulator.submit_checkpoint(submission)

    assert retry_receipt["remote_sequence"] == 2
    assert retry_receipt["anchored_event_sequence"] == 3
    assert retry_receipt["anchored_event_hash"] == "c" * 64

def test_rejects_unexpected_top_level_field(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["admin"] = True

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid submission fields",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_missing_top_level_field(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    del submission["submission_id"]

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid submission fields",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_unexpected_event_field(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"][0]["admin"] = True

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid event metadata",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_non_string_protocol_version(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["protocol_version"] = 1.0

    with pytest.raises(
        RemoteCheckpointError,
        match="Unsupported protocol version",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults

@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(
            lambda receipt: receipt.pop("vault_id"),
            id="missing-field",
        ),
        pytest.param(
            lambda receipt: receipt.update(
                {"unexpected": "value"}
            ),
            id="unexpected-field",
        ),
    ],
)
def test_rejects_invalid_receipt_field_sets(
    simulator,
    initial_submission,
    mutation,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    mutation(malformed_receipt)

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )


def test_rejects_non_canonical_receipt_uuid(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt["receipt_id"] = (
        malformed_receipt["receipt_id"].upper()
    )

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )


@pytest.mark.parametrize(
    "vault_id",
    [
        "",
        "contains spaces",
        "invalid/slash",
        "x" * 129,
        "\n",
    ],
)
def test_rejects_invalid_vault_identifier(
    simulator,
    initial_submission,
    vault_id,
):
    submission = copy.deepcopy(initial_submission)
    submission["vault_id"] = vault_id

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid vault identifier",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_malformed_receipt_fingerprint_format(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt["receipt_hash"] = "g" * 64

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )


def test_rejects_invalid_ed25519_signature(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt["signature"] = "00" * 64

    receipt_data = {
        key: value
        for key, value in malformed_receipt.items()
        if key != "receipt_hash"
    }

    malformed_receipt["receipt_hash"] = hashlib.sha256(
        RemoteCheckpointSimulator._canonical_json(
            receipt_data
        )
    ).hexdigest()

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )

@pytest.mark.parametrize(
    "sequence",
    [
        pytest.param(True, id="boolean-true"),
        pytest.param(False, id="boolean-false"),
        pytest.param(1.0, id="float"),
        pytest.param("1", id="string"),
        pytest.param(None, id="none"),
        pytest.param(0, id="zero"),
        pytest.param(-1, id="negative"),
    ],
)
def test_rejects_invalid_event_sequence_type_or_value(
    simulator,
    initial_submission,
    sequence,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"][0]["sequence"] = sequence

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid event sequence",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults

@pytest.mark.parametrize(
    "value",
    [
        pytest.param(float("nan"), id="nan"),
        pytest.param(float("inf"), id="positive-infinity"),
        pytest.param(float("-inf"), id="negative-infinity"),
    ],
)
def test_canonical_json_rejects_non_finite_numbers(value):
    with pytest.raises(ValueError):
        RemoteCheckpointSimulator._canonical_json(
            {"value": value}
        )

def test_rejects_invalid_hash_format(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"][0]["event_hash"] = "NOT-A-HASH"

    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid event hash",
    ):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults

def _resign_receipt(simulator, receipt):
    """Re-sign a modified receipt for semantic validation tests."""

    receipt.pop("receipt_hash", None)

    signed_fields = {
        key: value
        for key, value in receipt.items()
        if key != "signature"
    }

    receipt["signature"] = simulator._private_key.sign(
        simulator._canonical_json(signed_fields)
    ).hex()

    receipt["receipt_hash"] = hashlib.sha256(
        simulator._canonical_json(receipt)
    ).hexdigest()

    return receipt

@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("protocol_version", True),
        ("protocol_version", "2.0"),
        ("vault_id", "invalid/vault"),
        ("submission_id", "invalid submission"),
        ("remote_sequence", True),
        ("remote_sequence", 1.0),
        ("remote_sequence", 0),
        ("remote_sequence", -1),
        ("remote_sequence", MAX_SEQUENCE_NUMBER + 1),
        ("anchored_event_sequence", False),
        ("anchored_event_sequence", 1.0),
        ("anchored_event_sequence", 0),
        ("anchored_event_sequence", -1),
        ("anchored_event_sequence", MAX_SEQUENCE_NUMBER + 1),
        ("anchored_event_hash", "invalid-hash"),
        ("previous_receipt_hash", "invalid-hash"),
        ("receipt_id", "not-a-uuid"),
    ],
)
def test_rejects_semantically_invalid_signed_receipts(
    simulator,
    initial_submission,
    field,
    invalid_value,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt[field] = invalid_value

    _resign_receipt(simulator, malformed_receipt)

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )
class CustomSubmission(dict):
    """Dictionary subclass used to test strict input validation."""


@pytest.mark.parametrize(
    "invalid_container",
    [
        pytest.param(
            lambda submission: CustomSubmission(submission),
            id="dictionary-subclass",
        ),
        pytest.param(
            lambda submission: {
                **submission,
                "events": tuple(submission["events"]),
            },
            id="tuple-instead-of-list",
        ),
        pytest.param(
            lambda submission: {
                **submission,
                "unexpected": {"value"},
            },
            id="unexpected-set",
        ),
    ],
)

def test_rejects_non_standard_submission_containers(
    simulator,
    initial_submission,
    invalid_container,
):
    submission = invalid_container(
        copy.deepcopy(initial_submission)
    )

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_non_string_submission_keys(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission[123] = "invalid-key"

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_event_dictionary_subclass(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    submission["events"][0] = CustomSubmission(
        submission["events"][0]
    )

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_non_string_event_keys(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"][0][123] = "invalid-key"

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


def test_rejects_custom_dictionary_before_deepcopy(
    simulator,
    initial_submission,
):
    class CopyTrap(dict):
        def __deepcopy__(self, memo):
            raise AssertionError(
                "Custom deepcopy must never execute."
            )

    submission = CopyTrap(initial_submission)

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


class CustomReceipt(dict):
    """Dictionary subclass for receipt validation tests."""


class CustomBytes(bytes):
    """Bytes subclass for public-key validation tests."""


class CustomString(str):
    """String subclass for strict JSON type validation tests."""


def test_rejects_receipt_dictionary_subclass(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    non_standard_receipt = CustomReceipt(receipt)

    assert not verify_signed_receipt(
        non_standard_receipt,
        simulator.get_public_key(),
    )


def test_rejects_public_key_bytes_subclass(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    non_standard_key = CustomBytes(
        simulator.get_public_key()
    )

    assert not verify_signed_receipt(
        receipt,
        non_standard_key,
    )


def test_rejects_non_string_receipt_keys(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt[123] = "unexpected"

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )


def test_rejects_string_subclass_in_receipt(
    simulator,
    initial_submission,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt["protocol_version"] = (
        CustomString("1.0")
    )

    _resign_receipt(simulator, malformed_receipt)

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )


class CustomReceiptValue:
    """Unsupported custom object used in receipt tests."""


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("vault_id", []),
        ("vault_id", {"unexpected": "value"}),
        ("vault_id", CustomReceiptValue()),
        ("remote_sequence", []),
        ("remote_sequence", {"unexpected": "value"}),
        ("remote_sequence", CustomReceiptValue()),
        ("signature", []),
        ("receipt_hash", {}),
    ],
    ids=[
        "list-in-string-field",
        "dictionary-in-string-field",
        "custom-object-in-string-field",
        "list-in-integer-field",
        "dictionary-in-integer-field",
        "custom-object-in-integer-field",
        "list-in-signature-field",
        "dictionary-in-hash-field",
    ],
)
def test_rejects_nested_containers_and_custom_receipt_values(
    simulator,
    initial_submission,
    field,
    invalid_value,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    malformed_receipt = copy.deepcopy(receipt)
    malformed_receipt[field] = invalid_value

    assert not verify_signed_receipt(
        malformed_receipt,
        simulator.get_public_key(),
    )

@pytest.mark.parametrize(
    "invalid_key",
    [
        pytest.param(b"", id="empty-bytes"),
        pytest.param(b"x" * 31, id="short-key"),
        pytest.param(b"x" * 33, id="long-key"),
        pytest.param("not-a-public-key", id="string"),
        pytest.param(bytearray(b"x" * 32), id="bytearray"),
        pytest.param(memoryview(b"x" * 32), id="memoryview"),
        pytest.param(None, id="none"),
    ],
)
def test_rejects_invalid_public_key_types_and_lengths(
    simulator,
    initial_submission,
    invalid_key,
):
    receipt = simulator.submit_checkpoint(
        initial_submission
    )

    assert not verify_signed_receipt(
        receipt,
        invalid_key,
    )


class DeepcopyValueTrap:
    """Detects whether untrusted values reach deepcopy."""

    def __deepcopy__(self, memo):
        raise AssertionError(
            "Untrusted value reached deepcopy."
        )


def test_rejects_custom_value_before_deepcopy(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["vault_id"] = DeepcopyValueTrap()

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


@pytest.mark.parametrize(
    "sequence",
    [
        2**64,
        2**128,
        10**1000,
    ],
)
def test_rejects_excessively_large_sequence_numbers(
    simulator,
    initial_submission,
    sequence,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"][0]["sequence"] = sequence

    with pytest.raises(RemoteCheckpointError):
        simulator.submit_checkpoint(submission)

    assert "test-vault" not in simulator._vaults


from remote_checkpoint import MAX_REQUEST_BYTES


def test_accepts_request_within_size_limit(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    # Expand a valid identifier while staying within its
    # 128-character protocol limit.
    submission["vault_id"] = "v" * 128

    canonical_size = len(
        simulator._canonical_json(submission)
    )

    assert canonical_size <= MAX_REQUEST_BYTES

    receipt = simulator.submit_checkpoint(submission)

    assert receipt["vault_id"] == "v" * 128


def test_rejects_request_exceeding_size_limit(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    padding = "a" * 64

    while len(submission["events"]) < MAX_EVENTS_PER_SUBMISSION:
        submission["events"].append(
            {
                "sequence": len(submission["events"]) + 1,
                "previous_hash": padding,
                "event_hash": padding,
            }
        )

    canonical_size = len(simulator._canonical_json(submission))

    assert canonical_size > MAX_REQUEST_BYTES

    with pytest.raises(
        RemoteCheckpointError,
        match="maximum request size",
    ):
        simulator.submit_checkpoint(submission)

    assert submission["vault_id"] not in simulator._vaults

def test_rejects_remote_sequence_overflow_without_committing(
    simulator,
    initial_submission,
):
    # Establish a valid checkpoint first.
    first_receipt = simulator.submit_checkpoint(
        initial_submission
    )

    # Prepare the next valid checkpoint.
    submission = copy.deepcopy(initial_submission)
    submission["submission_id"] = "submission-overflow"
    submission["expected_remote_sequence"] = (
        MAX_SEQUENCE_NUMBER
    )
    submission["expected_remote_hash"] = (
        first_receipt["anchored_event_hash"]
    )

    submission["events"] = [
        {
            "sequence": 3,
            "previous_hash": first_receipt["anchored_event_hash"],
            "event_hash": "c" * 64,
        }
    ]

    # Simulate the remote counter reaching its maximum.
    simulator._vaults["test-vault"]["remote_sequence"] = (
        MAX_SEQUENCE_NUMBER
    )

    # Capture the state before attempting the submission.
    before = copy.deepcopy(
        simulator._vaults["test-vault"]
    )

    with pytest.raises(
        RemoteCheckpointError,
        match="sequence limit",
    ):
        simulator.submit_checkpoint(submission)

    # Rejection must not modify any stored state.
    assert simulator._vaults["test-vault"] == before

def test_structure_rejects_excessive_expected_remote_sequence(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["expected_remote_sequence"] = (
        MAX_SEQUENCE_NUMBER + 1
    )

    with pytest.raises(
        RemoteCheckpointError,
        match="Expected remote sequence is outside",
    ):
        simulator._validate_submission_structure(submission)


def test_structure_rejects_empty_event_list(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)
    submission["events"] = []

    with pytest.raises(
        RemoteCheckpointError,
        match="at least one event",
    ):
        simulator._validate_submission_structure(submission)


def test_structure_rejects_excessive_event_count(
    simulator,
    initial_submission,
):
    submission = copy.deepcopy(initial_submission)

    valid_event = {
        "sequence": 1,
        "previous_hash": GENESIS_HASH,
        "event_hash": "a" * 64,
    }

    submission["events"] = [
        copy.deepcopy(valid_event)
        for _ in range(MAX_EVENTS_PER_SUBMISSION + 1)
    ]

    with pytest.raises(
        RemoteCheckpointError,
        match="maximum event count",
    ):
        simulator._validate_submission_structure(submission)

def test_rejects_invalid_vault_id_when_getting_checkpoint(
    simulator,
):
    with pytest.raises(
        RemoteCheckpointError,
        match="Invalid vault identifier",
    ):
        simulator.get_latest_checkpoint("invalid vault")


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(
            lambda request: request.update(
                {"unexpected": True}
            ),
            id="unexpected-top-level-field",
        ),
        pytest.param(
            lambda request: request.update(
                {"protocol_version": "2.0"}
            ),
            id="unsupported-protocol-version",
        ),
        pytest.param(
            lambda request: request.update(
                {"submission_id": "invalid id"}
            ),
            id="invalid-submission-id",
        ),
        pytest.param(
            lambda request: request.update(
                {"expected_remote_sequence": True}
            ),
            id="invalid-expected-sequence",
        ),
        pytest.param(
            lambda request: request.update(
                {"expected_remote_hash": "invalid-hash"}
            ),
            id="invalid-expected-hash",
        ),
        pytest.param(
            lambda request: request.update(
                {"events": []}
            ),
            id="empty-events",
        ),
        pytest.param(
            lambda request: request["events"][0].pop(
                "event_hash"
            ),
            id="invalid-event-metadata",
        ),
        pytest.param(
            lambda request: request["events"][0].update(
                {"sequence": True}
            ),
            id="invalid-event-sequence",
        ),
        pytest.param(
            lambda request: request["events"][0].update(
                {"previous_hash": "invalid-hash"}
            ),
            id="invalid-previous-event-hash",
        ),
    ],
)
def test_semantic_validation_rejects_invalid_submissions(
    simulator,
    initial_submission,
    mutation,
):
    submission = copy.deepcopy(initial_submission)
    mutation(submission)

    with pytest.raises(RemoteCheckpointError):
        simulator._validate_submission(submission)


def test_deepcopy_failure_does_not_modify_remote_state(
    simulator,
    initial_submission,
    monkeypatch,
):
    def fail_deepcopy(value):
        raise TypeError("Simulated deepcopy failure.")

    monkeypatch.setattr(
        "remote_checkpoint.copy.deepcopy",
        fail_deepcopy,
    )

    with pytest.raises(
        RemoteCheckpointError,
        match="Submission cannot be copied safely",
    ):
        simulator.submit_checkpoint(initial_submission)

    assert simulator._vaults == {}


def test_canonical_serialization_failure_does_not_modify_remote_state(
    simulator,
    initial_submission,
    monkeypatch,
):
    def fail_canonical_json(value):
        raise TypeError("Simulated serialization failure.")

    monkeypatch.setattr(
        simulator,
        "_canonical_json",
        fail_canonical_json,
    )

    with pytest.raises(
        RemoteCheckpointError,
        match="Submission cannot be serialized",
    ):
        simulator.submit_checkpoint(initial_submission)

    assert simulator._vaults == {}
