"""Persistent storage package for the AEGIS out-of-process authority service."""

from aegis.authority_service.storage.revocation_store import SQLiteRevocationStore

__all__ = ["SQLiteRevocationStore"]
