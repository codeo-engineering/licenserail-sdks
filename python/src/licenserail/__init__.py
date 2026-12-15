"""LicenseRail: licensing for your software."""
from .client import ERROR_MESSAGES, ActivationResult, CheckResult, License, LicenseClient, UseResult, collect_fingerprint, error_message
from .core import (
    REVOKING_CODES, Fingerprint, compare_versions, evaluate, fingerprint_matches, hash_component, is_version, load_public_key, verify_token,
)
from .management import ApiRequestError, ManagementClient, verify_webhook
from .virtualization import detect_virtual_machine, start_detection

__all__ = [
    "ERROR_MESSAGES", "ActivationResult", "ApiRequestError", "CheckResult", "Fingerprint", "License", "LicenseClient", "ManagementClient",
    "REVOKING_CODES", "UseResult", "collect_fingerprint", "compare_versions", "detect_virtual_machine", "error_message", "evaluate",
    "fingerprint_matches", "hash_component", "is_version", "load_public_key", "start_detection", "verify_token", "verify_webhook",
]
__version__ = "0.1.10"
