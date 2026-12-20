"""Shared error type and passphrase setting for `evidex.bundle` and its helper modules."""

from __future__ import annotations

PASSPHRASE_ENV = "EVIDEX_KEY_PASSPHRASE"  # nosec B105 - the name of an environment variable


class BundleError(ValueError):
    pass
