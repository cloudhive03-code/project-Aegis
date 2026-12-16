class LogParseError(Exception):
    """Raised when a log cannot be parsed."""


class InvalidIncidentIdError(ValueError):
    """Raised when an incident ID does not follow the Aegis format."""


class NotificationError(Exception):
    """Raised when a notification cannot be delivered."""


class RepositoryDataError(Exception):
    """Raised when stored incident data is invalid or corrupted."""


class ConcurrentUpdateError(Exception):
    """Raised when an incident changed after it was retrieved."""


class EvidenceVaultError(Exception):
    """Raised when the evidence vault cannot be initialized or accessed."""


class EvidenceRegistryError(Exception):
    """Raised when evidence registry operations fail."""


class EvidenceCustodyError(Exception):
    """Raised when evidence custody operations fail."""


class EvidenceIntegrityError(Exception):
    """Raised when evidence integrity operations fail."""


class QuarantineRegistryError(Exception):
    """Raised when quarantine registry operations fail."""


class EvidenceAcquisitionError(Exception):
    """Raised when an evidence acquisition request is invalid."""


class AcquisitionJournalError(Exception):
    """Raised when acquisition journal operations fail."""


class AcquisitionManifestError(Exception):
    """Raised when acquisition manifest operations fail."""