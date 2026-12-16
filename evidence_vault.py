from pathlib import Path

from evidence_paths import get_default_evidence_vault_path
from exceptions import EvidenceVaultError

PROJECT_ROOT = Path(__file__).resolve().parent


VAULT_DIRECTORIES = (
    "objects",
    "metadata",
    "custody",
    "manifests",
    "quarantine",
    "quarantine/objects",
    "acquisition",
)


def initialize_evidence_vault(
    base_path: Path | None = None,
) -> Path:
    """
    Create and validate the evidence vault directory structure.

    The vault must be outside the Aegis project repository.
    """
    vault_path = (
        Path(base_path)
        if base_path is not None
        else get_default_evidence_vault_path()
    )

    try:
        resolved_vault_path = vault_path.resolve()

        if (
            resolved_vault_path == PROJECT_ROOT
            or PROJECT_ROOT in resolved_vault_path.parents
        ):
            raise EvidenceVaultError(
                "Evidence vault must be outside the Aegis repository: "
                f"{resolved_vault_path}"
            )

        resolved_vault_path.mkdir(parents=True, exist_ok=True)

        if not resolved_vault_path.is_dir():
            raise EvidenceVaultError(
                f"Evidence vault path is not a directory: "
                f"{resolved_vault_path}"
            )
        for directory_name in VAULT_DIRECTORIES:
            directory_path = resolved_vault_path / directory_name
            directory_path.mkdir(exist_ok=True)

            if not directory_path.is_dir():
                raise EvidenceVaultError(
                    f"Evidence vault component is not a directory: "
                    f"{directory_path}"
                )

    except OSError as exc:
        raise EvidenceVaultError(
            f"Failed to initialize evidence vault at "
            f"{vault_path}: {exc}"
        ) from exc

    return resolved_vault_path