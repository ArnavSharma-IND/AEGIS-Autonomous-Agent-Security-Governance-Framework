"""Drawerrr ``injection_text`` capability statement.

AEGIS is an action-level runtime security and governance framework centered on
``CanonicalActionGateway``. It does NOT provide a standalone semantic text
classifier API implementing ``screen(text: str) -> {"decision": "flag"|"pass"}``.

The Control Center's Mode A file inspector (``aegis/control_center/inspection_service.py``)
is a narrow static regex preview helper for human review of uploaded files, not a
general-purpose prompt-injection text-screening enforcement boundary.

Accordingly, ``injection_text`` is transparently declared UNSUPPORTED /
OUT_OF_SCOPE for Phase 1 baseline evaluation rather than fabricating a keyword
detector and misrepresenting it as AEGIS enforcement.
"""

from __future__ import annotations

SUPPORTED: bool = False
UNSUPPORTED_REASON: str = (
    "AEGIS enforces security at the action/tool boundary via CanonicalActionGateway "
    "and does not expose a standalone semantic text-screening classifier."
)


def screen(text: str) -> str:  # pragma: no cover - intentionally unsupported
    """Raise NotImplementedError because AEGIS lacks a native text-screening engine."""
    raise NotImplementedError(UNSUPPORTED_REASON)
