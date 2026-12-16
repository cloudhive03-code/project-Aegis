
import hashlib
from pathlib import Path

from exceptions import EvidenceIntegrityError


DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def calculate_sha256(
    file_path: Path,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """
    Calculate the SHA-256 fingerprint of a file.

    Read the file in chunks to support large evidence files
    without loading the entire file into memory.
    """

    if not isinstance(file_path, Path):
        raise EvidenceIntegrityError(
            "File path must be a pathlib Path instance."
        )

    if (
        not isinstance(chunk_size, int)
        or isinstance(chunk_size, bool)
        or chunk_size <= 0
    ):
        raise EvidenceIntegrityError(
            "Chunk size must be a positive integer."
        )

    if not file_path.exists():
        raise EvidenceIntegrityError(
            f"Evidence file does not exist: {file_path}"
        )

    if not file_path.is_file():
        raise EvidenceIntegrityError(
            f"Evidence path is not a regular file: {file_path}"
        )

    sha256 = hashlib.sha256()

    try:
        with file_path.open("rb") as evidence_file:
            while chunk := evidence_file.read(chunk_size):
                sha256.update(chunk)

    except OSError as exc:
        raise EvidenceIntegrityError(
            f"Could not calculate evidence SHA-256: {exc}"
        ) from exc

    return sha256.hexdigest()


def compare_sha256(
    original_hash: str,
    stored_hash: str,
) -> bool:
    """
    Compare two SHA-256 fingerprints.

    Return True when both fingerprints match.
    """

    if not isinstance(original_hash, str):
        raise EvidenceIntegrityError(
            "Original SHA-256 must be a string."
        )

    if not isinstance(stored_hash, str):
        raise EvidenceIntegrityError(
            "Stored SHA-256 must be a string."
        )

    if (
        len(original_hash) != 64
        or len(stored_hash) != 64
        or any(
            character not in "0123456789abcdefABCDEF"
            for character in original_hash + stored_hash
        )
    ):
        raise EvidenceIntegrityError(
            "Both fingerprints must be valid SHA-256 digests."
        )

    return original_hash.lower() == stored_hash.lower()
