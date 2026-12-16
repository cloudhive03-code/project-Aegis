
import hashlib

import pytest

from pathlib import Path

from evidence_integrity import (
    calculate_sha256,
    compare_sha256,
)
from exceptions import EvidenceIntegrityError


def test_calculate_sha256_returns_correct_fingerprint(tmp_path):
    evidence_file = tmp_path / "evidence.txt"
    content = b"Original evidence content"

    evidence_file.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()

    assert calculate_sha256(evidence_file) == expected_hash


def test_calculate_sha256_supports_multiple_chunks(tmp_path):
    evidence_file = tmp_path / "large-evidence.bin"
    content = b"A" * 10000

    evidence_file.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()

    assert calculate_sha256(
        evidence_file,
        chunk_size=1024,
    ) == expected_hash


def test_calculate_sha256_rejects_missing_file(tmp_path):
    missing_file = tmp_path / "missing.txt"

    with pytest.raises(
        EvidenceIntegrityError,
        match="does not exist",
    ):
        calculate_sha256(missing_file)


def test_calculate_sha256_rejects_directory(tmp_path):
    with pytest.raises(
        EvidenceIntegrityError,
        match="not a regular file",
    ):
        calculate_sha256(tmp_path)


@pytest.mark.parametrize(
    "chunk_size",
    [0, -1, 1.5, True],
)
def test_calculate_sha256_rejects_invalid_chunk_size(
    tmp_path,
    chunk_size,
):
    evidence_file = tmp_path / "evidence.txt"
    evidence_file.write_text("Evidence", encoding="utf-8")

    with pytest.raises(
        EvidenceIntegrityError,
        match="positive integer",
    ):
        calculate_sha256(evidence_file, chunk_size)


def test_calculate_sha256_rejects_string_path(tmp_path):
    evidence_file = tmp_path / "evidence.txt"
    evidence_file.write_text("Evidence", encoding="utf-8")

    with pytest.raises(
        EvidenceIntegrityError,
        match="pathlib Path",
    ):
        calculate_sha256(str(evidence_file))


def test_compare_sha256_returns_true_when_hashes_match():
    fingerprint = hashlib.sha256(b"Evidence").hexdigest()

    assert compare_sha256(fingerprint, fingerprint) is True


def test_compare_sha256_returns_false_when_hashes_differ():
    original_hash = hashlib.sha256(b"Original").hexdigest()
    stored_hash = hashlib.sha256(b"Modified").hexdigest()

    assert compare_sha256(original_hash, stored_hash) is False


def test_compare_sha256_is_case_insensitive():
    fingerprint = hashlib.sha256(b"Evidence").hexdigest()

    assert compare_sha256(
        fingerprint.upper(),
        fingerprint.lower(),
    ) is True


@pytest.mark.parametrize(
    ("original_hash", "stored_hash"),
    [
        ("invalid", "a" * 64),
        ("a" * 64, "invalid"),
        ("a" * 63, "b" * 64),
        ("g" * 64, "b" * 64),
        (None, "b" * 64),
        ("a" * 64, None),
    ],
)
def test_compare_sha256_rejects_invalid_hashes(
    original_hash,
    stored_hash,
):
    with pytest.raises(EvidenceIntegrityError):
        compare_sha256(original_hash, stored_hash)

def test_calculate_sha256_handles_empty_file(tmp_path):
    evidence_file = tmp_path / "empty.txt"
    evidence_file.write_bytes(b"")

    expected_hash = hashlib.sha256(b"").hexdigest()

    assert calculate_sha256(evidence_file) == expected_hash

def test_calculate_sha256_wraps_file_read_error(
    tmp_path,
    monkeypatch,
):
    evidence_file = tmp_path / "evidence.txt"
    evidence_file.write_text("Evidence", encoding="utf-8")

    def fail_open(self, *args, **kwargs):
        raise OSError("Simulated read failure")

    monkeypatch.setattr(Path, "open", fail_open)

    with pytest.raises(
        EvidenceIntegrityError,
        match="Could not calculate evidence SHA-256",
    ):
        calculate_sha256(evidence_file)