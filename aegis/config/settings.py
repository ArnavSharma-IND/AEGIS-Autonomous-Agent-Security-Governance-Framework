"""Environment-based configuration for AEGIS."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class AegisSettings:
    """Runtime settings loaded from environment variables with safe defaults."""

    env: str = "development"
    policy_path: Path = Path("policies/default_policy.yaml")
    evidence_db_path: str = "aegis_evidence.db"
    sandbox_root: Path = Path("./sandbox_workspace")
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "AegisSettings":
        return cls(
            env=os.getenv("AEGIS_ENV", "development"),
            policy_path=Path(os.getenv("AEGIS_POLICY_PATH", "policies/default_policy.yaml")),
            evidence_db_path=os.getenv("AEGIS_EVIDENCE_DB_PATH", "aegis_evidence.db"),
            sandbox_root=Path(os.getenv("AEGIS_SANDBOX_ROOT", "./sandbox_workspace")),
            log_level=os.getenv("AEGIS_LOG_LEVEL", "INFO"),
        )
