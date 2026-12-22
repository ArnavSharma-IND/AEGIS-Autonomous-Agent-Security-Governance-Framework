"""Strict file validation and filename sanitisation for untrusted uploads."""

import json
from pathlib import Path
import re

import yaml

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".txt", ".json", ".yaml", ".yml", ".csv", ".md"})
ALLOWED_MIME_TYPES: frozenset[str] = frozenset({
    "text/plain",
    "text/csv",
    "text/markdown",
    "text/yaml",
    "text/x-yaml",
    "application/json",
    "application/yaml",
    "application/x-yaml",
    "application/octet-stream",
})
MAX_UPLOAD_BYTES: int = 1_048_576  # 1 MiB


class FileValidationError(ValueError):
    """Raised when an uploaded file fails security or format validation."""


def sanitize_filename(raw_name: str) -> str:
    """Reject path traversal and return a safe basename."""
    if not raw_name or "\x00" in raw_name:
        raise FileValidationError("Invalid or empty filename.")
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name:
        # Allow browser-supplied path only if basename is clean? No, reject traversal explicitly.
        if ".." in raw_name or "\\" in raw_name or "/" in raw_name:
            raise FileValidationError("Path traversal or directory separators are not permitted in filename.")
    name = Path(raw_name).name.strip()
    if not name or name in (".", ".."):
        raise FileValidationError("Invalid filename.")
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
    return cleaned[:128]


def validate_upload(filename: str, mime_type: str | None, data: bytes) -> tuple[str, str, str, str]:
    """Validate filename, size, MIME type, UTF-8 encoding, and structured syntax."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise FileValidationError(
            f"Unsupported file extension '{ext or '<none>'}'. Supported formats: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
        )

    if len(data) == 0:
        raise FileValidationError("Uploaded file is empty (0 bytes).")
    if len(data) > MAX_UPLOAD_BYTES:
        raise FileValidationError(
            f"Uploaded file exceeds maximum size limit ({len(data)} > {MAX_UPLOAD_BYTES} bytes)."
        )

    norm_mime = (mime_type or "text/plain").split(";")[0].strip().lower()
    if norm_mime not in ALLOWED_MIME_TYPES:
        raise FileValidationError(f"Unsupported or mismatched MIME type '{norm_mime}'.")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileValidationError("Uploaded file must be valid UTF-8 plain text.") from exc

    if ext == ".json":
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            raise FileValidationError(f"Malformed JSON content: {exc.msg}") from exc
    elif ext in (".yaml", ".yml"):
        try:
            yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise FileValidationError(f"Malformed YAML content: {exc}") from exc

    return safe_name, ext, norm_mime, text
