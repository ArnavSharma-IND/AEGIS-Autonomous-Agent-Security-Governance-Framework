"""Action normalization helpers for the Canonical Action Gateway."""

from aegis.core.action import ActionEnvelope


class ActionNormalizer:
    """Normalizes ActionEnvelope fields without silently mutating security semantics."""

    def normalize(self, envelope: ActionEnvelope) -> ActionEnvelope:
        """Return a normalized ActionEnvelope (e.g., slash-normalized resource)."""
        resource = envelope.resource
        if resource is not None:
            normalized_res = resource.replace("\\", "/").strip()
            if normalized_res != resource:
                return envelope.model_copy(update={"resource": normalized_res})
        return envelope
