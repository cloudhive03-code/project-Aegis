
import os
from pathlib import Path


def get_default_evidence_vault_path() -> Path:
    """
    Return the default local evidence-vault location.

    The vault is stored outside the project repository
    to prevent accidental publication of evidence.
    """
    local_app_data = os.environ.get("LOCALAPPDATA")

    if not local_app_data:
        raise RuntimeError(
            "LOCALAPPDATA environment variable is unavailable. "
            "Cannot determine the default evidence-vault location."
        )

    return (
        Path(local_app_data)
        / "Aegis"
        / "evidence-vault"
    )
